"""Phase 6 acceptance through the command line.

No request goes to any site's login, sign-up, or password-reset address.
Without an HIBP key the HIBP result is `skipped` and the reason is shown.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import pytest
import respx
from fakes import FakeClock
from scanning import FakeLookup, pinned, source_resolver
from typer.testing import CliRunner, Result

from nos_eye import cli
from nos_eye.connectors.registry import builtin_connectors
from nos_eye.username.schema import load_sites

runner = CliRunner()
# A path segment, or a word in one, that names an account page.
ACCOUNT_PAGES = re.compile(
    r"(?:^|[/_.?=&-])(?:log[-_]?in|log[-_]?on|sign[-_]?(?:in|up|on)|register|registration|"
    r"password|passwd|reset|forgot|recover|recovery|oauth|auth)(?:$|[/_.?=&-])",
    re.IGNORECASE,
)
RECORDS = {
    ("example.com", "MX"): ["10 mail.example.com."],
    ("example.com", "TXT"): ["v=spf1 -all"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"],
}
GRAVATAR = {
    "profile_url": "https://gravatar.com/invented",
    "avatar_url": "https://0.gravatar.com/avatar/x",
    "verified_accounts": [],
}
BREACHES = [{"Name": "ExampleShop", "BreachDate": "2019-05-01", "DataClasses": ["Passwords"]}]


@pytest.fixture
def keys() -> dict[str, str]:
    return {"HIBP_API_KEY": "0" * 32}


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch, keys: dict[str, str]) -> None:
    def environment() -> cli.ScanEnvironment:
        return cli.ScanEnvironment(
            resolver=source_resolver(),
            lookup=FakeLookup(RECORDS),
            clock=FakeClock(),
            connectors=builtin_connectors(),
            keys=keys,
        )

    monkeypatch.setattr(cli, "scan_environment", environment)


def scan(tmp_path: Path, address: str) -> tuple[Result, dict[str, Any], list[Any]]:
    db = tmp_path / "cli.db"
    created = runner.invoke(cli.app, ["--db", str(db), "case", "create", "Mail", "--purpose", "t"])
    assert created.exit_code == 0
    out = tmp_path / "report.json"
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("api.gravatar.com")).respond(json=GRAVATAR)
        mock.get(
            scheme="https", host=pinned("haveibeenpwned.com"), path__startswith="/api/v3/paste"
        ).respond(404)
        mock.get(scheme="https", host=pinned("haveibeenpwned.com")).respond(json=BREACHES)
        mock.get(scheme="https", host=pinned("keys.openpgp.org")).respond(404)
        result = runner.invoke(
            cli.app, ["--db", str(db), "scan", "email", address, "--case", "1", "--out", str(out)]
        )
        calls = list(mock.calls)
    report = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    return result, report, calls


def test_email_scan_uses_only_api_hosts_and_no_account_pages(tmp_path: Path) -> None:
    result, report, calls = scan(tmp_path, "someone@example.com")
    assert result.exit_code == 0, result.output
    hosts = {call.request.url.host for call in calls}
    assert hosts == {
        pinned("api.gravatar.com"),
        pinned("haveibeenpwned.com"),
        pinned("keys.openpgp.org"),
    }
    for call in calls:
        assert not ACCOUNT_PAGES.search(call.request.url.path), call.request.url
    kinds = {finding["kind"] for finding in report["findings"]}
    assert {"email_syntax", "dns_mx", "spf", "dmarc", "gravatar_profile", "breach"} <= kinds
    output = " ".join(result.output.split())
    for text in ("Mail servers: mail.example.com", "SPF: present, all=-", "DMARC: policy none"):
        assert text in output
    assert "Have I Been Pwned" in output and "ExampleShop" in output


# The one exception: the entra connector reads Microsoft's public OpenID discovery
# document, which is served from the sign-in host. Its own test checks that it asks
# for nothing but that document.
DISCOVERY_ONLY = {"entra": {"login.microsoftonline.com"}}


def test_no_connector_or_site_targets_account_pages() -> None:
    for name, connector in builtin_connectors().items():
        for host in connector.meta.hosts - DISCOVERY_ONLY.get(name, set()):
            assert not ACCOUNT_PAGES.search(host), (name, host)
    for site in load_sites().sites:
        for value in site.model_dump(mode="json").values():
            if isinstance(value, str) and value.startswith("http"):
                path = "/" + value.split("/", 3)[3] if value.count("/") >= 3 else ""
                assert not ACCOUNT_PAGES.search(path), (site.id, value)


class TestWithoutHibpKey:
    @pytest.fixture
    def keys(self) -> dict[str, str]:
        return {}

    def test_hibp_is_skipped_and_the_reason_is_shown(self, tmp_path: Path) -> None:
        result, report, calls = scan(tmp_path, "someone@example.com")
        assert result.exit_code == 0, result.output
        assert "Set HIBP_API_KEY to use hibp." in result.output
        [hibp] = [source for source in report["sources"] if source["name"] == "hibp"]
        assert hibp["status"] == "skipped"
        [unchecked] = [entry for entry in report["not_checked"] if entry["name"] == "hibp"]
        assert unchecked["reasons"] == ["Set HIBP_API_KEY to use hibp."]
        assert pinned("haveibeenpwned.com") not in {call.request.url.host for call in calls}
        with sqlite3.connect(tmp_path / "cli.db") as raw:
            outcomes = raw.execute(
                "SELECT outcome FROM source_calls WHERE source = 'hibp'"
            ).fetchall()
        assert outcomes in ([], [("skipped",)])


@pytest.mark.parametrize("address", ["not-an-address", "a..b@example.com", "a@b@example.com"])
def test_invalid_address_is_a_usage_error(tmp_path: Path, address: str) -> None:
    result, _, calls = scan(tmp_path, address)
    assert result.exit_code == 2
    assert calls == []


class TestCaseReportAfterScan:
    """A source skipped during a scan stays visible in the case report later."""

    @pytest.fixture
    def keys(self) -> dict[str, str]:
        return {}

    def test_skipped_source_and_reason_reach_the_case_report(self, tmp_path: Path) -> None:
        result, _, _ = scan(tmp_path, "someone@example.com")
        assert result.exit_code == 0, result.output
        out = runner.invoke(
            cli.app, ["--db", str(tmp_path / "cli.db"), "report", "1", "--format", "json"]
        )
        assert out.exit_code == 0, out.output
        data = json.loads(out.output)
        [hibp] = [entry for entry in data["not_checked"] if entry["name"] == "hibp"]
        assert hibp["statuses"] == {"skipped": 1}
        assert hibp["reasons"] == ["someone@example.com: Set HIBP_API_KEY to use hibp."]
        html = runner.invoke(cli.app, ["--db", str(tmp_path / "cli.db"), "report", "1"])
        assert "Set HIBP_API_KEY to use hibp." in html.output
