"""Pivot links: one link per index, values normalized and encoded, nothing sent."""

from __future__ import annotations

import json
import socket
from urllib.parse import urlsplit

import pytest
from typer.testing import CliRunner

from nos_eye import cli
from nos_eye.models import EntityType
from nos_eye.normalize import NormalizationError
from nos_eye.pivots import pivot_links

runner = CliRunner()


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        (EntityType.DOMAIN, "Example.COM.", "https://crt.sh/?q=example.com"),
        (EntityType.HOST, "www.example.com", "https://bgp.he.net/dns/www.example.com"),
        (EntityType.IP, "93.184.216.34", "https://www.shodan.io/host/93.184.216.34"),
        (EntityType.IP, "2001:db8::1", "https://bgp.he.net/ip/2001%3Adb8%3A%3A1"),
        (EntityType.ASN, "as15133", "https://bgp.he.net/AS15133"),
        (EntityType.ASN, "15133", "https://www.peeringdb.com/asn/15133"),
        (
            EntityType.CERTIFICATE,
            "AA" * 32,
            "https://crt.sh/?sha256=" + "aa" * 32,
        ),
        (
            EntityType.EMAIL,
            "Someone@Example.com",
            "https://keys.openpgp.org/search?q=someone%40example.com",
        ),
        (EntityType.USERNAME, "example_user", "https://github.com/example_user"),
        (
            EntityType.ORGANIZATION,
            "Example Org & Co",
            "https://opencorporates.com/companies?q=example+org+%26+co",
        ),
        (
            EntityType.URL,
            "https://example.com/a b",
            "https://web.archive.org/web/*/https://example.com/a%20b",
        ),
    ],
)
def test_links_use_the_normalized_value(kind: EntityType, value: str, expected: str) -> None:
    urls = {link.url for link in pivot_links(kind, value)}
    assert expected in urls


@pytest.mark.parametrize("kind", list(EntityType))
def test_every_link_is_https_and_names_are_unique(kind: EntityType) -> None:
    samples = {
        EntityType.DOMAIN: "example.com",
        EntityType.HOST: "www.example.com",
        EntityType.IP: "93.184.216.34",
        EntityType.ASN: "AS15133",
        EntityType.CERTIFICATE: "ab" * 32,
        EntityType.ORGANIZATION: "Example Org",
        EntityType.EMAIL: "someone@example.com",
        EntityType.USERNAME: "example_user",
        EntityType.ACCOUNT: "https://social.example/u/example_user",
        EntityType.URL: "https://example.com/page",
    }
    links = pivot_links(kind, samples[kind])
    assert links
    assert len({link.name for link in links}) == len(links)
    for link in links:
        parts = urlsplit(link.url)
        assert parts.scheme == "https"
        assert parts.netloc and "@" not in parts.netloc
        assert " " not in link.url and "\n" not in link.url


def test_values_cannot_break_out_of_the_url() -> None:
    for link in pivot_links(EntityType.ORGANIZATION, "Example/../#?x=1"):
        parts = urlsplit(link.url)
        assert "#" not in link.url
        assert parts.netloc in {
            "opencorporates.com",
            "www.sec.gov",
            "en.wikipedia.org",
            "github.com",
        }


def test_invalid_values_are_refused() -> None:
    with pytest.raises(NormalizationError):
        pivot_links(EntityType.IP, "example.com")
    with pytest.raises(NormalizationError):
        pivot_links(EntityType.DOMAIN, "exa mple.com")


def test_cli_prints_links_and_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("no network access")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    result = runner.invoke(cli.app, ["pivots", "ip", "93.184.216.34", "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["kind"] == "ip"
    assert "sends the value" in payload["note"]
    names = {link["name"] for link in payload["links"]}
    assert {"Shodan", "Censys", "VirusTotal", "AbuseIPDB"} <= names

    table = runner.invoke(cli.app, ["pivots", "domain", "example.com"])
    assert table.exit_code == 0, table.output
    assert "crt.sh" in table.output
    assert "Opening one sends the value" in table.output


def test_cli_rejects_bad_kinds_and_values() -> None:
    assert runner.invoke(cli.app, ["pivots", "phone", "1"]).exit_code == 2
    assert runner.invoke(cli.app, ["pivots", "ip", "not-an-ip"]).exit_code == 2
