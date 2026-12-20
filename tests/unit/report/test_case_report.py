"""Phase 7 acceptance: the case report in HTML, CSV, and JSON.

- The HTML report is a single file that opens without internet access.
- Fake data containing <script> does not execute.
- Sources that could not be checked are visible.
- CSV cells that start with =, +, -, or @ are neutralized.
- Only http and https links are clickable.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path

import pytest
from typer.testing import CliRunner

from nos_eye import cli
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.report.tables import neutralize
from nos_eye.store import db

runner = CliRunner()
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
SCRIPT = "<script>alert(1)</script>"
IMG = '<img src=x onerror="alert(2)">'
OWN_IP = "203.0.114.10"


@pytest.fixture
def database(tmp_path: Path) -> Path:
    path = tmp_path / "report.db"
    connection = db.open_database(path)
    with db.transaction(connection):
        case = db.insert_case(
            connection,
            name=f"Audit {SCRIPT}",
            purpose="self-audit",
            authorization_note=None,
            created_at=NOW,
            expires_at=NOW + timedelta(days=90),
        )
        run = db.insert_run(
            connection,
            case.id,
            started_at=NOW,
            options={"kind": "domain", "target": "example.com"},
            status="partial",
        )
        domain = db.upsert_entity(connection, case.id, EntityType.DOMAIN, "example.com", NOW)
        ip = db.upsert_entity(connection, case.id, EntityType.IP, OWN_IP, NOW)

        def finding(entity_id: int, kind: str, data: dict[str, object], **extra: object) -> int:
            row = db.insert_finding(
                connection,
                case_id=case.id,
                entity_id=entity_id,
                run_id=run.id,
                source=str(extra.get("source", "dns")),
                kind=kind,
                data=data,  # type: ignore[arg-type]
                evidence_url=extra.get("url"),  # type: ignore[arg-type]
                fetched_at=NOW,
                confidence=Confidence.CONFIRMED,
                confidence_reason=str(extra.get("reason", "DNS answer")),
            )
            return row.id

        for name in ("www.example.com", "shop.example.com"):
            host = db.upsert_entity(connection, case.id, EntityType.HOST, name, NOW)
            evidence = finding(host.id, "dns_a", {"address": OWN_IP})
            db.insert_relation(
                connection,
                case_id=case.id,
                src_id=host.id,
                dst_id=ip.id,
                type="resolves_to",
                finding_id=evidence,
            )
        finding(
            domain.id,
            "page_title",
            {"title": SCRIPT, "html": IMG, "formula": '=HYPERLINK("http://x")'},
            source="invented",
            url="javascript:alert(3)",
            reason="@SUM(1+1)",
        )
        finding(
            domain.id,
            "archived_url",
            {"url": "https://example.com/old"},
            source="wayback",
            url="https://web.archive.org/web/2020/https://example.com/old",
        )
        for source, host, outcome in (
            ("dns", "example.com", Outcome.FOUND),
            ("crtsh", "crt.sh", Outcome.BLOCKED),
            ("hibp", "haveibeenpwned.com", Outcome.SKIPPED),
        ):
            db.insert_source_call(
                connection,
                run_id=run.id,
                source=source,
                host=host,
                status=429 if outcome is Outcome.BLOCKED else None,
                outcome=outcome,
                duration_ms=5,
                from_cache=False,
                at=NOW,
            )
        db.insert_source_message(
            connection,
            run_id=run.id,
            source="crtsh",
            entity="example.com",
            outcome=Outcome.BLOCKED,
            message="crt.sh answered 429 Too Many Requests.",
            at=NOW,
        )
        db.insert_source_message(
            connection,
            run_id=run.id,
            source="hibp",
            entity="someone@example.com",
            outcome=Outcome.SKIPPED,
            message="Set HIBP_API_KEY to use hibp.",
            at=NOW,
        )
    connection.close()
    return path


def report(database: Path, *args: str) -> str:
    result = runner.invoke(cli.app, ["--db", str(database), "report", "1", *args])
    assert result.exit_code == 0, result.output
    return result.output


class Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def parse(html: str) -> Tags:
    parser = Tags()
    parser.feed(html)
    return parser


def test_html_is_one_offline_file(database: Path, tmp_path: Path) -> None:
    out = tmp_path / "out" / "report.html"
    message = report(database, "--format", "html", "--out", str(out))
    assert "Wrote the html report of case 1" in message
    html = out.read_text(encoding="utf-8")
    tags = parse(html).tags
    names = {tag for tag, _ in tags}
    # Nothing that loads another file or runs code.
    assert not names & {"script", "link", "img", "iframe", "object", "embed", "form", "base"}
    for _, attrs in tags:
        assert "src" not in attrs
        assert not any(name.startswith("on") for name in attrs)
    assert "@import" not in html and "url(" not in html
    [csp] = [attrs["content"] for tag, attrs in tags if attrs.get("http-equiv")]
    assert csp is not None and "default-src 'none'" in csp and "script-src" not in csp


def test_script_in_data_is_escaped(database: Path) -> None:
    html = report(database, "--format", "html")
    assert SCRIPT not in html and IMG not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=" in html


def test_only_web_links_are_clickable(database: Path) -> None:
    html = report(database, "--format", "html")
    hrefs = [attrs["href"] for tag, attrs in parse(html).tags if tag == "a"]
    assert hrefs
    for href in hrefs:
        assert href is not None
        assert href.startswith(("#", "http://", "https://")), href
    assert "https://web.archive.org/web/2020/https://example.com/old" in hrefs
    assert "javascript:alert(3)" in html  # shown as text
    for tag, attrs in parse(html).tags:
        if tag == "a" and attrs["href"] and attrs["href"].startswith("http"):
            assert attrs.get("rel") == "noopener noreferrer nofollow"


def test_unchecked_sources_are_visible(database: Path) -> None:
    html = report(database, "--format", "html")
    section = html[html.index('id="not-checked"') :]
    assert "crtsh" in section and "blocked" in section
    assert "crt.sh answered 429 Too Many Requests." in section
    assert "hibp" in section and "Set HIBP_API_KEY to use hibp." in section
    assert "1 of 1" in section
    summary = html[html.index('id="summary"') : html.index('id="findings"')]
    assert "2 source(s) could not be checked" in summary


def test_report_has_every_section(database: Path) -> None:
    html = report(database, "--format", "html")
    for section in ("summary", "findings", "relations", "graph", "not-checked", "method"):
        assert f'id="{section}"' in html
    assert "<svg" in html and "shared_ip" in html


def test_csv_cells_are_neutralized(database: Path) -> None:
    text = report(database, "--format", "csv")
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][0] == "id"
    cells = [cell for row in rows[1:] for cell in row]
    for cell in cells:
        assert not cell.startswith(("=", "+", "-", "@")), cell
    assert "'@SUM(1+1)" in cells


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("=1+1", "'=1+1"),
        ("+1", "'+1"),
        ("-1", "'-1"),
        ("@cmd", "'@cmd"),
        ("\x00=1+1", "'=1+1"),
        (" =1+1", "' =1+1"),
        ("\t@cmd", "' @cmd"),
        (" plain", " plain"),
        ("plain", "plain"),
        (None, ""),
        (True, "true"),
        ({"a": "=b"}, '{"a": "=b"}'),
    ],
)
def test_neutralize(value: object, expected: str) -> None:
    assert neutralize(value) == expected


def test_csv_relations_and_not_checked_tables(database: Path) -> None:
    relations = list(
        csv.reader(io.StringIO(report(database, "--format", "csv", "--table", "relations")))
    )
    origins = {row[3] for row in relations[1:]}
    assert origins == {"stored", "inferred"}
    unchecked = list(
        csv.reader(io.StringIO(report(database, "--format", "csv", "--table", "not-checked")))
    )
    assert {row[0] for row in unchecked[1:]} == {"crtsh", "hibp"}


def test_json_report(database: Path) -> None:
    data = json.loads(report(database, "--format", "json"))
    assert data["case"]["name"] == f"Audit {SCRIPT}"
    assert data["summary"]["findings"] == 4
    assert data["summary"]["inferred_relations"] == 1
    assert data["summary"]["incomplete_runs"] is True
    [inferred] = data["inferred"]
    assert inferred["rule"] == "shared_ip"
    assert inferred["members"] == ["host:shop.example.com", "host:www.example.com"]
    assert {entry["name"] for entry in data["not_checked"]} == {"crtsh", "hibp"}
    assert data["graph"]["nodes"]


def test_missing_case_is_an_error(database: Path) -> None:
    result = runner.invoke(cli.app, ["--db", str(database), "report", "9"])
    assert result.exit_code == 1
    assert "9" in result.output


def test_unknown_format_is_a_usage_error(database: Path) -> None:
    result = runner.invoke(cli.app, ["--db", str(database), "report", "1", "--format", "pdf"])
    assert result.exit_code == 2


def test_report_does_not_contain_api_keys(database: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "f" * 32
    monkeypatch.setenv("HIBP_API_KEY", secret)
    for fmt in ("html", "csv", "json"):
        assert secret not in report(database, "--format", fmt)


def test_empty_case_report(tmp_path: Path) -> None:
    path = tmp_path / "empty.db"
    created = runner.invoke(
        cli.app, ["--db", str(path), "case", "create", "Empty", "--purpose", "t"]
    )
    assert created.exit_code == 0
    html = report(path, "--format", "html")
    assert "No findings." in html and "No relations to draw." in html
    assert re.search(r"Every source that was called answered", html)
