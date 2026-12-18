"""Phase 8 acceptance: the local web UI.

- A case created in the CLI shows the same data in the web UI.
- The UI cannot be reached from another machine: it binds to 127.0.0.1 only and
  refuses any other Host header; forms need a CSRF token and the same origin.
- It is usable with a keyboard: a skip link, labelled controls, real links and
  buttons, no script, and a visible focus style.
"""

from __future__ import annotations

import json
import time
from contextlib import closing
from html.parser import HTMLParser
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
from nos_eye.models import Confidence, EntityType, Outcome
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


def post(client: TestClient, url: str, data: dict[str, str], **headers: str) -> Any:
    return client.post(url, data=data, headers={"Origin": BASE, **headers})


# --- Keyboard and markup checks ------------------------------------------------------------


class Markup(HTMLParser):
    """Collects what the keyboard checks need from a page."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.labels_for: set[str] = set()
        self.label_depth = 0
        self.wrapped: list[str] = []
        self.first_link: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        self.tags.append((tag, attributes))
        if tag == "label":
            self.label_depth += 1
            if attributes.get("for"):
                self.labels_for.add(str(attributes["for"]))
        if tag in ("input", "select", "textarea") and self.label_depth:
            self.wrapped.append(str(attributes.get("name")))
        if tag == "a" and self.first_link is None:
            self.first_link = attributes.get("href")

    def handle_endtag(self, tag: str) -> None:
        if tag == "label":
            self.label_depth -= 1


def check_keyboard(html: str) -> None:
    page = Markup()
    page.feed(html)
    assert page.first_link == "#main", "the first link skips to the content"
    assert ("main", {"id": "main", "tabindex": "-1"}) in page.tags
    for tag, attributes in page.tags:
        assert tag != "script"
        assert not any(name.startswith("on") for name in attributes), (tag, attributes)
        assert int(attributes.get("tabindex") or 0) <= 0, "no custom tab order"
        if tag == "a":
            assert attributes.get("href"), "every link has a target, so Tab reaches it"
        if tag in ("input", "select", "textarea") and attributes.get("type") != "hidden":
            labelled = attributes.get("id") in page.labels_for or attributes.get("name") in (
                page.wrapped
            )
            assert labelled, f"{tag} {attributes} has no label"


# --- Acceptance: the same data as the CLI --------------------------------------------------


def test_a_case_created_in_the_cli_shows_the_same_data(
    db_path: Path, client: TestClient, mocked: Any
) -> None:
    invoke(db_path, "case", "create", "Mail audit", "--purpose", "self-audit")
    invoke(db_path, "scan", "email", "someone@example.com", "--case", "1")
    cli_report = json.loads(invoke(db_path, "report", "1", "--format", "json").stdout)

    listing = client.get("/")
    assert listing.status_code == 200
    assert "Mail audit" in listing.text
    assert f"<td>{len(cli_report['findings'])}</td>" in listing.text

    page = client.get("/cases/1")
    assert page.status_code == 200
    summary = cli_report["summary"]
    assert f"<b>{summary['findings']}</b>" in page.text
    assert f"<b>{summary['entities']}</b>" in page.text

    findings = client.get("/cases/1/findings")
    assert findings.status_code == 200
    assert f"{len(cli_report['findings'])} of {len(cli_report['findings'])} findings" in (
        findings.text
    )
    for finding in cli_report["findings"]:
        assert f'id="finding-{finding["id"]}"' in findings.text
        assert f"<td>{finding['kind']}</td>" in findings.text

    download = client.get("/cases/1/report?format=json")
    assert download.status_code == 200
    web_report = download.json()
    for key in ("findings", "relations", "inferred", "not_checked", "sources", "case"):
        assert web_report[key] == cli_report[key], key


def test_findings_filters(db_path: Path, client: TestClient, mocked: Any) -> None:
    invoke(db_path, "case", "create", "Mail", "--purpose", "t")
    invoke(db_path, "scan", "email", "someone@example.com", "--case", "1")
    with closing(db.open_database(db_path)) as connection:
        rows = connection.execute("SELECT kind, source FROM findings").fetchall()
    total = len(rows)
    breaches = sum(1 for row in rows if row["kind"] == "breach")
    assert breaches == 1

    page = client.get("/cases/1/findings", params={"kind": "breach"})
    assert f"{breaches} of {total} findings" in page.text
    assert "ExampleShop" in page.text
    assert '<option value="breach" selected>' in page.text

    page = client.get("/cases/1/findings", params={"q": "examplesh"})
    assert f"1 of {total} findings" in page.text

    page = client.get("/cases/1/findings", params={"source": "no-such-source"})
    assert f"0 of {total} findings" in page.text
    check_keyboard(page.text)


def test_findings_are_paged(client: TestClient, db_path: Path) -> None:
    with closing(db.open_database(db_path)) as connection:
        case_id = service.create_case(connection, name="Many", purpose="t", now=web._now()).id
        entity = db.upsert_entity(connection, case_id, EntityType.DOMAIN, "example.com", web._now())
        for number in range(web.PAGE_SIZE + 5):
            db.insert_finding(
                connection,
                case_id=case_id,
                entity_id=entity.id,
                run_id=None,
                source="test",
                kind="note",
                data={"n": number},
                evidence_url=None,
                fetched_at=web._now(),
                confidence=Confidence.WEAK,
                confidence_reason="test",
                expires_at=None,
            )
    first = client.get(f"/cases/{case_id}/findings")
    assert "page 1 of 2" in first.text
    assert 'href="?page=2" rel="next"' in first.text
    second = client.get(f"/cases/{case_id}/findings", params={"page": 2})
    assert second.text.count('id="finding-') == 5


# --- Starting a scan and live progress -----------------------------------------------------


def wait_for_run(client: TestClient, url: str) -> str:
    for _ in range(200):
        page = client.get(url)
        if 'http-equiv="refresh"' not in page.text:
            return str(page.text)
        time.sleep(0.05)
    raise AssertionError("the scan did not finish")


def test_start_a_scan_and_follow_its_progress(client: TestClient, mocked: Any) -> None:
    created = post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    assert created.status_code == 303
    assert created.headers["location"] == "/cases/1"

    started = post(
        client,
        "/cases/1/scans",
        {"csrf": token(client), "kind": "email", "value": "someone@example.com"},
    )
    assert started.status_code == 303
    run_url = started.headers["location"]
    assert run_url == "/cases/1/runs/1"

    final = wait_for_run(client, run_url)
    assert "completed" in final or "partial" in final
    assert "breach" in final
    check_keyboard(final)

    case = client.get("/cases/1")
    assert "someone@example.com" in case.text
    assert 'href="/cases/1/runs/1"' in case.text


def test_running_page_refreshes_and_can_stop_refreshing(client: TestClient, db_path: Path) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    with closing(db.open_database(db_path)) as connection:
        db.insert_run(connection, 1, started_at=web._now(), options={}, status="running")
    page = client.get("/cases/1/runs/1")
    assert f'<meta http-equiv="refresh" content="{web.REFRESH_SECONDS}">' in page.text
    assert 'role="status"' in page.text
    quiet = client.get("/cases/1/runs/1", params={"refresh": 0})
    assert 'http-equiv="refresh"' not in quiet.text


def test_only_one_scan_runs_at_a_time(client: TestClient) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    state = client.app.state.web  # type: ignore[attr-defined]
    state.task = SimpleNamespace(done=lambda: False)
    state.running = (1, 7)
    refused = post(
        client, "/cases/1/scans", {"csrf": token(client), "kind": "domain", "value": "example.com"}
    )
    assert refused.status_code == 409
    assert 'href="/cases/1/runs/7"' in refused.text
    state.task = None


def test_a_bad_scan_value_is_shown_not_crashed(client: TestClient) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    bad = post(client, "/cases/1/scans", {"csrf": token(client), "kind": "email", "value": "no"})
    assert bad.status_code == 400
    assert 'role="alert"' in bad.text
    unknown = post(client, "/cases/1/scans", {"csrf": token(client), "kind": "phone", "value": "1"})
    assert unknown.status_code == 400


# --- Acceptance: not reachable from another machine ----------------------------------------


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
    response = client.get("/", headers={"Host": host})
    assert response.status_code == 400
    assert "Mail" not in response.text


@pytest.mark.parametrize("host", ["127.0.0.1:8123", "localhost:8123", "LOCALHOST:8123"])
def test_local_host_headers_are_accepted(client: TestClient, host: str) -> None:
    assert client.get("/", headers={"Host": host}).status_code == 200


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


def test_forms_need_the_csrf_token(client: TestClient) -> None:
    missing = post(client, "/cases", {"name": "X", "purpose": "t"})
    assert missing.status_code == 403
    wrong = post(client, "/cases", {"csrf": "guess", "name": "X", "purpose": "t"})
    assert wrong.status_code == 403
    assert "X" not in client.get("/").text.split("<h1>Cases</h1>")[1].split("New case")[0]


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "http://evil.example"},
        {"Origin": "null"},
        {"Origin": "http://127.0.0.1:9999"},
        {"Origin": "", "Referer": "http://evil.example/page"},
    ],
)
def test_forms_from_another_origin_are_refused(client: TestClient, headers: dict[str, str]) -> None:
    data = {"csrf": token(client), "name": "X", "purpose": "t"}
    response = client.post("/cases", data=data, headers=headers)
    assert response.status_code == 403


def test_cross_site_fetch_without_origin_is_refused(client: TestClient) -> None:
    data = {"csrf": token(client), "name": "X", "purpose": "t"}
    response = client.post("/cases", data=data, headers={"Sec-Fetch-Site": "cross-site"})
    assert response.status_code == 403


def test_security_headers(client: TestClient) -> None:
    response = client.get("/")
    csp = response.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "script-src" not in csp
    assert "frame-ancestors 'none'" in csp
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"
    assert "server" not in response.headers
    refused = client.get("/", headers={"Host": "evil.example"})
    assert "default-src 'none'" in refused.headers["content-security-policy"]


def test_no_api_docs_are_exposed(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


# --- Escaping, downloads, deleting ---------------------------------------------------------


def test_case_values_are_escaped(client: TestClient) -> None:
    payload = "<script>alert(1)</script>"
    post(client, "/cases", {"csrf": token(client), "name": payload, "purpose": '"><img src=x>'})
    for url in ("/", "/cases/1", "/cases/1/findings", "/cases/1/graph"):
        page = client.get(url)
        assert payload not in page.text
        assert '"><img src=x>' not in page.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text


@pytest.mark.parametrize(
    ("query", "media", "name"),
    [
        ("format=html", "text/html", "nos-eye-case-1.html"),
        ("format=json", "application/json", "nos-eye-case-1.json"),
        ("format=csv&table=findings", "text/csv", "nos-eye-case-1-findings.csv"),
        ("format=csv&table=relations", "text/csv", "nos-eye-case-1-relations.csv"),
        ("format=csv&table=not-checked", "text/csv", "nos-eye-case-1-not-checked.csv"),
    ],
)
def test_report_downloads(client: TestClient, query: str, media: str, name: str) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    response = client.get(f"/cases/1/report?{query}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(media)
    assert response.headers["content-disposition"] == f'attachment; filename="{name}"'


def test_bad_report_format_and_missing_case(client: TestClient) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    assert client.get("/cases/1/report?format=pdf").status_code == 400
    assert client.get("/cases/1/report?format=csv&table=x").status_code == 400
    assert client.get("/cases/99").status_code == 404
    assert client.get("/cases/99/report").status_code == 404
    assert client.get("/cases/1/runs/5").status_code == 404


def test_scope_can_be_added(client: TestClient) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    added = post(
        client,
        "/cases/1/scope",
        {"csrf": token(client), "kind": "domain", "value": "Example.COM", "authorized": "on"},
    )
    assert added.status_code == 303
    page = client.get("/cases/1")
    assert '<tr><td>domain</td><td class="value">example.com</td>' in page.text
    bad = post(client, "/cases/1/scope", {"csrf": token(client), "kind": "domain", "value": "a b"})
    assert bad.status_code == 400


def test_deleting_needs_confirmation(client: TestClient) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    refused = post(client, "/cases/1/delete", {"csrf": token(client)})
    assert refused.status_code == 400
    assert client.get("/cases/1").status_code == 200
    deleted = post(client, "/cases/1/delete", {"csrf": token(client), "confirm": "on"})
    assert deleted.status_code == 303
    assert client.get("/cases/1").status_code == 404


# --- Acceptance: usable with a keyboard ----------------------------------------------------


def test_every_page_is_keyboard_usable(client: TestClient, mocked: Any) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    started = post(
        client,
        "/cases/1/scans",
        {"csrf": token(client), "kind": "email", "value": "someone@example.com"},
    )
    wait_for_run(client, started.headers["location"])
    for url in ("/", "/cases/1", "/cases/1/findings", "/cases/1/graph", "/cases/1/runs/1"):
        page = client.get(url)
        assert page.status_code == 200, url
        check_keyboard(page.text)


def test_the_stylesheet_shows_focus(client: TestClient) -> None:
    css = client.get("/static/app.css")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
    assert ":focus-visible" in css.text
    assert ".skip:focus" in css.text


def test_sources_page_shows_status_but_never_a_key(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "never-show-this-key-42"
    monkeypatch.setenv("HIBP_API_KEY", secret)
    monkeypatch.delenv("BRAVE_API_KEY", raising=False)
    page = client.get("/sources")
    assert page.status_code == 200
    assert secret not in page.text
    assert "<code>HIBP_API_KEY</code> set (required)" in page.text
    assert "<code>BRAVE_API_KEY</code> not set (required)" in page.text
    for name in builtin_connectors():
        assert f"<td>{name}</td>" in page.text
    check_keyboard(page.text)


def test_changes_page(client: TestClient, db_path: Path) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    with closing(db.open_database(db_path)) as connection:
        entity = db.upsert_entity(connection, 1, EntityType.DOMAIN, "example.com", web._now())
        for number, address in ((1, "192.0.2.1"), (2, "192.0.2.2")):
            run = db.insert_run(
                connection,
                1,
                started_at=web._now(),
                options={"kind": "domain", "target": "example.com"},
                status="completed",
            )
            db.insert_source_call(
                connection,
                run_id=run.id,
                source="dns",
                host="dns",
                status=None,
                outcome=Outcome.FOUND,
                duration_ms=1,
                from_cache=False,
                at=web._now(),
            )
            db.insert_finding(
                connection,
                case_id=1,
                entity_id=entity.id,
                run_id=run.id,
                source="dns",
                kind="dns_a",
                data={"address": address, "n": number},
                evidence_url=None,
                fetched_at=web._now(),
                confidence=Confidence.CONFIRMED,
                confidence_reason="test",
            )
    run_page = client.get("/cases/1/runs/2")
    assert 'href="/cases/1/changes?to_run=2"' in run_page.text
    page = client.get("/cases/1/changes?to_run=2")
    assert page.status_code == 200
    assert "192.0.2.2" in page.text.split('id="added"')[1].split('id="gone"')[0]
    assert "192.0.2.1" in page.text.split('id="gone"')[1].split('id="not-rechecked"')[0]
    check_keyboard(page.text)
    alone = client.get("/cases/1/changes?to_run=1")
    assert alone.status_code == 400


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


def test_the_case_page_offers_ip_and_deep_scans(client: TestClient) -> None:
    post(client, "/cases", {"csrf": token(client), "name": "Web", "purpose": "t"})
    page = client.get("/cases/1")
    assert 'value="ip"' in page.text
    assert 'name="deep"' in page.text
    check_keyboard(page.text)


# --- Dashboard, entities, search, and pivot pages ------------------------------------------------


def test_the_dashboard_shows_totals_and_recent_scans(
    db_path: Path, client: TestClient, mocked: Any
) -> None:
    invoke(db_path, "case", "create", "Mail audit", "--purpose", "self-audit")
    invoke(db_path, "scan", "email", "someone@example.com", "--case", "1")
    page = client.get("/")
    assert page.status_code == 200
    assert 'href="/cases/1/runs/1"' in page.text
    assert 'aria-current="page"' in page.text
    assert 'class="tally"' in page.text
    check_keyboard(page.text)


def test_the_entity_list_and_entity_page(db_path: Path, client: TestClient, mocked: Any) -> None:
    invoke(db_path, "case", "create", "Mail audit", "--purpose", "self-audit")
    invoke(db_path, "scan", "email", "someone@example.com", "--case", "1")
    with closing(db.open_database(db_path)) as connection:
        entity = db.find_entity(connection, 1, EntityType.EMAIL, "someone@example.com")
    assert entity is not None

    listing = client.get("/cases/1/entities")
    assert listing.status_code == 200
    assert f'href="/cases/1/entities/{entity.id}"' in listing.text
    check_keyboard(listing.text)
    only_email = client.get("/cases/1/entities", params={"type": "email"})
    assert "someone@example.com" in only_email.text

    page = client.get(f"/cases/1/entities/{entity.id}")
    assert page.status_code == 200
    assert "someone@example.com" in page.text
    assert "ExampleShop" in page.text
    # Pivot links are offered, with the note that opening one shares the value.
    assert "keys.openpgp.org" in page.text
    assert "nos-eye does not open these links" in page.text
    assert 'rel="noopener noreferrer"' in page.text
    check_keyboard(page.text)

    findings = client.get("/cases/1/findings")
    assert f'href="/cases/1/entities/{entity.id}"' in findings.text


def test_an_entity_of_another_case_is_not_shown(
    db_path: Path, client: TestClient, mocked: Any
) -> None:
    invoke(db_path, "case", "create", "One", "--purpose", "t")
    invoke(db_path, "case", "create", "Two", "--purpose", "t")
    invoke(db_path, "scan", "email", "someone@example.com", "--case", "1")
    with closing(db.open_database(db_path)) as connection:
        entity = db.find_entity(connection, 1, EntityType.EMAIL, "someone@example.com")
    assert entity is not None
    assert client.get(f"/cases/2/entities/{entity.id}").status_code == 404
    assert client.get("/cases/9/entities").status_code == 404


def test_search_finds_entities_and_findings_across_cases(
    db_path: Path, client: TestClient, mocked: Any
) -> None:
    invoke(db_path, "case", "create", "Mail audit", "--purpose", "self-audit")
    invoke(db_path, "scan", "email", "someone@example.com", "--case", "1")

    empty = client.get("/search")
    assert empty.status_code == 200
    check_keyboard(empty.text)

    page = client.get("/search", params={"q": "someone@"})
    assert page.status_code == 200
    assert 'role="status"' in page.text
    assert "/cases/1/entities/" in page.text
    check_keyboard(page.text)

    breach = client.get("/search", params={"q": "exampleshop"})
    assert "/cases/1/findings#finding-" in breach.text

    scoped = client.get("/search", params={"q": "exampleshop", "case": "1"})
    assert "in case 1" in scoped.text
    assert client.get("/search", params={"q": "exampleshop", "case": "9"}).status_code == 404

    short = client.get("/search", params={"q": "a"})
    assert short.status_code == 200
    assert 'role="alert"' in short.text


def test_search_treats_wildcards_as_text(db_path: Path, client: TestClient, mocked: Any) -> None:
    invoke(db_path, "case", "create", "Mail audit", "--purpose", "self-audit")
    invoke(db_path, "scan", "email", "someone@example.com", "--case", "1")
    page = client.get("/search", params={"q": "%%"})
    assert "0 entities and 0 findings" in page.text
    page = client.get("/search", params={"q": "__"})
    assert "0 entities and 0 findings" in page.text


def test_the_pivot_page_builds_links_without_calling_them(client: TestClient) -> None:
    with respx.mock(assert_all_called=False) as mock:
        page = client.get("/pivots", params={"kind": "domain", "value": "Example.COM"})
        assert not mock.calls
    assert page.status_code == 200
    assert "https://crt.sh/?q=example.com" in page.text
    assert "nos-eye does not open these links" in page.text
    check_keyboard(page.text)

    form = client.get("/pivots")
    assert form.status_code == 200
    check_keyboard(form.text)

    assert client.get("/pivots", params={"kind": "nope", "value": "x"}).status_code == 400
    assert client.get("/pivots", params={"kind": "ip", "value": "not an ip"}).status_code == 400


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-17T12:00:00+00:00", "2026-12-17 12:00 UTC"),
        ("2026-12-17T15:00:00+03:00", "2026-12-17 12:00 UTC"),
        (None, ""),
        ("", ""),
        ("not a time", "not a time"),
    ],
)
def test_when_formats_stored_times(value: object, expected: str) -> None:
    assert web.when(value) == expected
