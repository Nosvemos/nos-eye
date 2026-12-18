"""The terminal report's breach exposure table for a domain scan."""

from __future__ import annotations

from typing import Any

from rich.console import Console

from nos_eye.report.terminal import SHOWN_ALIASES, print_scan_report


def report(findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "run": {"id": 1, "status": "completed"},
        "target": {"kind": "domain", "target": "example.com"},
        "limits": {"depth": 2},
        "sources": [],
        "findings": findings,
        "entities": [],
        "messages": [],
    }


def render(findings: list[dict[str, Any]]) -> str:
    console = Console(width=200, record=True)
    print_scan_report(console, report(findings))
    return " ".join(console.export_text().split())


def test_service_breach_and_exposed_addresses_are_shown_with_the_source() -> None:
    aliases = [{"alias": f"user{i:02d}", "breaches": ["ExampleShop"]} for i in range(12)]
    text = render(
        [
            {
                "entity": "example.com",
                "source": "hibp-catalog",
                "kind": "service_breach",
                "data": {
                    "name": "ExampleCom",
                    "title": "Example",
                    "breach_date": "2021-03-04",
                    "accounts": 1234,
                    "data_classes": ["Email addresses", "Passwords"],
                },
            },
            {
                "entity": "example.com",
                "source": "hibp-domain",
                "kind": "breached_accounts",
                "data": {"accounts": 12, "breaches": {"ExampleShop": 12}, "aliases": aliases},
            },
        ]
    )
    assert "Breach exposure (source: Have I Been Pwned, haveibeenpwned.com)" in text
    assert "Service breach: Example" in text
    assert "2021-03-04, 1234 addresses" in text
    assert "Addresses in breaches: 12" in text
    assert "user00" in text
    assert f"user{SHOWN_ALIASES:02d}" not in text
    assert "and 2 more" in text
    assert "ExampleShop (12)" in text


def test_no_breach_finding_prints_no_table() -> None:
    assert "Breach exposure" not in render([])
