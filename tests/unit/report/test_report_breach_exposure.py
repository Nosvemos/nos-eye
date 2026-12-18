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
    console = Console(width=400, record=True)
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


def test_each_breach_and_customer_exposure_are_shown() -> None:
    text = render(
        [
            {
                "entity": "example.com",
                "source": "hibp-domain",
                "kind": "breached_accounts",
                "data": {
                    "accounts": 2,
                    "credential_accounts": 1,
                    "latest_breach": {"name": "OtherSite", "breach_date": "2021-02-03"},
                    "breaches": {"OtherSite": 2, "ExampleShop": 1},
                    "aliases": [{"alias": "alice"}, {"alias": "bob"}],
                },
            },
            {
                "entity": "example.com",
                "source": "hibp-domain",
                "kind": "domain_breach",
                "data": {
                    "title": "Example Shop",
                    "addresses": 1,
                    "breach_date": "2019-05-01",
                    "data_classes": ["Email addresses", "Passwords"],
                    "exposes_credentials": True,
                    "aliases": ["bob"],
                },
            },
            {
                "entity": "example.com",
                "source": "hibp-stealer-customers",
                "kind": "stealer_log_customers",
                "data": {"accounts": 3, "email_domains": {"mail.example": 2}},
            },
        ]
    )
    assert "Addresses in breaches: 2, 1 with sign-in data exposed" in text
    assert "latest breach OtherSite (2021-02-03)" in text
    assert "Example Shop, 2019-05-01: 1 addresses (sign-in data exposed)" in text
    assert "Email addresses, Passwords" in text
    assert "Customer accounts in stealer logs: 3" in text
    assert "mail.example (2)" in text


def email_report(findings: list[dict[str, Any]]) -> str:
    data = report(findings)
    data["target"] = {"kind": "email", "target": "someone@example.com"}
    console = Console(width=200, record=True)
    print_scan_report(console, data)
    return " ".join(console.export_text().split())


def test_email_breaches_pastes_and_stealer_logs_are_shown() -> None:
    text = email_report(
        [
            {
                "entity": "someone@example.com",
                "source": "hibp",
                "kind": "breach",
                "confidence": "confirmed",
                "data": {
                    "title": "Example Shop",
                    "name": "ExampleShop",
                    "breach_date": "2019-05-01",
                    "data_classes": ["Email addresses", "Passwords"],
                    "exposes_credentials": True,
                },
            },
            {
                "entity": "someone@example.com",
                "source": "hibp-pastes",
                "kind": "paste",
                "data": {
                    "site": "Pastebin",
                    "title": "dump",
                    "date": None,
                    "addresses_in_paste": 139,
                },
            },
            {
                "entity": "someone@example.com",
                "source": "hibp-stealer-email",
                "kind": "stealer_log_websites",
                "data": {"count": 1, "websites": ["shop.example"]},
            },
        ]
    )
    assert "Example Shop" in text
    assert "1 of these breaches exposed passwords or other sign-in data" in text
    assert "Pastes (source: Have I Been Pwned, haveibeenpwned.com)" in text
    assert "Pastebin" in text and "139" in text
    assert "credentials for 1 websites were captured: shop.example" in text
