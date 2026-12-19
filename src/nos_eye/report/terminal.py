"""Terminal tables for a scan report. All source text is printed as plain text."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

from pydantic import JsonValue
from rich.console import Console
from rich.table import Table
from rich.text import Text

from nos_eye.normalize import strip_control_characters

SITE_PREFIX = "site:"
SHOWN_SITES = 25

_STATUS_STYLE = {
    "found": "green",
    "not_found": "dim",
    "skipped": "yellow",
    "unknown": "yellow",
    "blocked": "red",
    "error": "red",
}


def _text(value: object, style: str = "") -> Text:
    return Text(strip_control_characters(str(value)), style=style)


def _items(report: Mapping[str, JsonValue], key: str) -> list[dict[str, JsonValue]]:
    value = report.get(key)
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def print_scan_report(console: Console, report: Mapping[str, JsonValue]) -> None:
    run = report.get("run")
    target = report.get("target")
    limits = report.get("limits")
    if not isinstance(run, dict) or not isinstance(target, dict) or not isinstance(limits, dict):
        raise ValueError("Not a scan report.")

    console.print(
        _text(
            f"Run {run['id']}: {target.get('kind')} {target.get('target')}, status {run['status']}"
        )
    )

    sources = Table(title="Sources")
    for column in ("Source", "Status", "Calls", "Findings", "Outcomes"):
        sources.add_column(column)
    all_sources = _items(report, "sources")
    sites = [source for source in all_sources if str(source.get("name")).startswith(SITE_PREFIX)]
    for source in all_sources:
        if source in sites:
            continue
        status = str(source.get("status"))
        outcomes = source.get("outcomes")
        summary = (
            ", ".join(f"{key} {value}" for key, value in outcomes.items())
            if isinstance(outcomes, dict)
            else ""
        )
        sources.add_row(
            _text(source.get("name")),
            _text(status, _STATUS_STYLE.get(status, "")),
            _text(source.get("calls")),
            _text(source.get("findings")),
            _text(summary),
        )
    if sources.row_count:
        console.print(sources)
    if sites:
        counts = Counter(str(site.get("status")) for site in sites)
        console.print(
            _text(
                f"Sites checked: {len(sites)} ("
                + ", ".join(f"{name} {count}" for name, count in sorted(counts.items()))
                + ")"
            )
        )

    accounts = _items(report, "accounts")
    if accounts:
        table = Table(title="Accounts using this name (the same name is not the same person)")
        for column in ("Site", "URL", "Confidence"):
            table.add_column(column)
        for account in accounts:
            table.add_row(
                _text(account.get("site")),
                _text(account.get("url")),
                _text(account.get("confidence")),
            )
        console.print(table)

    _print_email(console, _items(report, "findings"), _items(report, "messages"))
    _print_breach_exposure(console, _items(report, "findings"))

    kinds = Counter(
        (str(finding.get("source")), str(finding.get("kind")))
        for finding in _items(report, "findings")
    )
    findings = Table(title="Findings")
    for column in ("Source", "Kind", "Count"):
        findings.add_column(column)
    for (source_name, kind), count in sorted(kinds.items()):
        findings.add_row(_text(source_name), _text(kind), _text(count))
    console.print(findings)

    types = Counter(str(entity.get("type")) for entity in _items(report, "entities"))
    console.print(
        _text(
            "Entities: "
            + (", ".join(f"{name} {count}" for name, count in sorted(types.items())) or "none")
        )
    )
    console.print(
        _text(
            f"Requests used: {limits.get('requests_used')} of {limits.get('max_requests')}; "
            f"entities seen: {limits.get('entities_seen')} of {limits.get('max_entities')}; "
            f"not scanned: {limits.get('out_of_scope')} out of scope, "
            f"{limits.get('beyond_depth')} beyond depth {limits.get('depth')}"
        )
    )
    reached = limits.get("reached")
    if isinstance(reached, list) and reached:
        console.print(_text("Limits reached: " + ", ".join(map(str, reached)), "yellow"))
    not_checked = [
        item
        for item in _items(report, "not_checked")
        if str(item.get("name")).startswith(SITE_PREFIX)
    ]
    if not_checked:
        names = ", ".join(
            f"{str(item.get('name')).removeprefix(SITE_PREFIX)} ({item.get('status')})"
            for item in not_checked[:SHOWN_SITES]
        )
        more = len(not_checked) - SHOWN_SITES
        suffix = f", and {more} more (see the JSON report)" if more > 0 else ""
        console.print(_text(f"Sites that could not be checked: {names}{suffix}", "yellow"))
    for message in _items(report, "messages"):
        if str(message.get("source")).startswith(SITE_PREFIX):
            continue
        console.print(
            _text(
                f"{message.get('source')} ({message.get('outcome')}) on "
                f"{message.get('entity')}: {message.get('message')}",
                _STATUS_STYLE.get(str(message.get("outcome")), ""),
            )
        )


EMAIL_SOURCES = ("email_dns", "gravatar", "hibp", "hibp-pastes", "hibp-stealer-email")


def _print_email(
    console: Console,
    findings: list[dict[str, JsonValue]],
    messages: list[dict[str, JsonValue]] | None = None,
) -> None:
    """Mail setup, Gravatar, and breaches, when the scan target was an email address.

    A lookup that failed or was not sent is shown as not checked, never as none found.
    """
    unchecked: dict[str, str] = {}
    for message in messages or []:
        outcome = str(message.get("outcome"))
        if message.get("source") != "email_dns" or outcome in ("found", "not_found"):
            continue
        text = str(message.get("message"))
        labels = [label for label in ("MX", "SPF", "DMARC") if text.startswith(f"{label}:")]
        for label in labels or ["MX", "SPF", "DMARC"]:
            unchecked.setdefault(label, f"not checked ({outcome})")

    def missing(label: str) -> str:
        return unchecked.get(label, "none found")

    by_kind: dict[str, list[dict[str, JsonValue]]] = {}
    for finding in findings:
        if finding.get("source") in EMAIL_SOURCES:
            by_kind.setdefault(str(finding.get("kind")), []).append(finding)
    if not by_kind:
        return

    def data(finding: dict[str, JsonValue]) -> dict[str, JsonValue]:
        value = finding.get("data")
        return value if isinstance(value, dict) else {}

    lines = []
    for syntax in by_kind.get("email_syntax", []):
        info = data(syntax)
        flags = [
            name
            for name, on in (
                ("role account", info.get("role_account")),
                ("subaddress", info.get("subaddress")),
            )
            if on
        ]
        lines.append(
            "Syntax: "
            + ("valid" if info.get("valid") else "not valid")
            + (f" ({', '.join(flags)})" if flags else "")
        )
    mx = [
        str(data(f).get("exchange")) for f in by_kind.get("dns_mx", []) if data(f).get("exchange")
    ]
    lines.append("Mail servers: " + (", ".join(mx) if mx else missing("MX")))
    spf = by_kind.get("spf", [])
    lines.append("SPF: " + (f"present, all={data(spf[0]).get('all')}" if spf else missing("SPF")))
    dmarc = by_kind.get("dmarc", [])
    lines.append(
        "DMARC: " + (f"policy {data(dmarc[0]).get('policy')}" if dmarc else missing("DMARC"))
    )
    for profile in by_kind.get("gravatar_profile", []):
        lines.append(f"Gravatar profile: {data(profile).get('profile_url')}")
        accounts = data(profile).get("verified_accounts")
        if isinstance(accounts, list):
            for account in accounts:
                if isinstance(account, dict):
                    lines.append(
                        f"  verified by Gravatar: {account.get('service')} {account.get('url')}"
                    )
    # One call a line: the text is cleaned of line breaks before it is printed.
    console.print(_text("Email"))
    for line in lines:
        console.print(_text("  " + line))

    breaches = by_kind.get("breach", [])
    if breaches:
        table = Table(title="Breaches (source: Have I Been Pwned, haveibeenpwned.com)")
        for column in ("Breach", "Date", "Data types", "Sign-in data", "Confidence"):
            table.add_column(column, overflow="fold")
        for breach in breaches:
            info = data(breach)
            classes = info.get("data_classes")
            table.add_row(
                _text(info.get("title") or info.get("name")),
                _text(info.get("breach_date")),
                _text(", ".join(str(c) for c in classes) if isinstance(classes, list) else ""),
                _text("exposed" if info.get("exposes_credentials") else "no"),
                _text(breach.get("confidence")),
            )
        console.print(table)
        exposed = sum(1 for b in breaches if data(b).get("exposes_credentials"))
        if exposed:
            console.print(
                _text(
                    f"{exposed} of these breaches exposed passwords or other sign-in data: "
                    "change that password everywhere it was used and turn on two-factor sign-in."
                )
            )

    pastes = by_kind.get("paste", [])
    if pastes:
        table = Table(title="Pastes (source: Have I Been Pwned, haveibeenpwned.com)")
        for column in ("Paste site", "Title", "Date", "Addresses in paste"):
            table.add_column(column, overflow="fold")
        for paste in pastes:
            info = data(paste)
            table.add_row(
                _text(info.get("site")),
                _text(info.get("title") or ""),
                _text(info.get("date") or "unknown"),
                _text(info.get("addresses_in_paste")),
            )
        console.print(table)

    for stealer in by_kind.get("stealer_log_websites", []):
        info = data(stealer)
        sites = info.get("websites")
        names = ", ".join(str(site) for site in sites) if isinstance(sites, list) else ""
        console.print(
            _text(
                f"Infostealer logs (source: Have I Been Pwned): credentials for "
                f"{info.get('count')} websites were captured: {names}"
            )
        )


SHOWN_ALIASES = 10


def _print_breach_exposure(console: Console, findings: list[dict[str, JsonValue]]) -> None:
    """Breaches of the domain's own service and exposed addresses on it, from HIBP."""
    rows: list[tuple[str, str, str, str]] = []
    for finding in findings:
        kind = finding.get("kind")
        info = finding.get("data")
        if not isinstance(info, dict):
            continue
        subject = str(finding.get("entity") or "")
        if kind == "service_breach":
            classes = info.get("data_classes")
            rows.append(
                (
                    subject,
                    f"Service breach: {info.get('title') or info.get('name')}",
                    f"{info.get('breach_date') or '?'}, {info.get('accounts') or '?'} addresses",
                    ", ".join(str(c) for c in classes) if isinstance(classes, list) else "",
                )
            )
        elif kind == "domain_breach":
            classes = info.get("data_classes")
            aliases = info.get("aliases")
            names = [str(a) for a in aliases] if isinstance(aliases, list) else []
            count = info.get("addresses")
            more = (count if isinstance(count, int) else len(names)) - SHOWN_ALIASES
            shown = ", ".join(names[:SHOWN_ALIASES]) + (f", and {more} more" if more > 0 else "")
            sign_in = " (sign-in data exposed)" if info.get("exposes_credentials") else ""
            rows.append(
                (
                    subject,
                    f"{info.get('title') or info.get('name')}, {info.get('breach_date') or '?'}: "
                    f"{info.get('addresses')} addresses{sign_in}",
                    shown,
                    ", ".join(str(c) for c in classes) if isinstance(classes, list) else "",
                )
            )
        elif kind == "stealer_log_customers":
            domains = info.get("email_domains")
            top = (
                ", ".join(f"{name} ({count})" for name, count in list(domains.items())[:5])
                if isinstance(domains, dict)
                else ""
            )
            rows.append(
                (
                    subject,
                    f"Customer accounts in stealer logs: {info.get('accounts')}",
                    "Credentials captured while signing in to this website; "
                    "the addresses are in your HIBP dashboard.",
                    top,
                )
            )
        elif kind in ("breached_accounts", "stealer_log_accounts"):
            field = "breaches" if kind == "breached_accounts" else "websites"
            label = "Addresses in breaches" if field == "breaches" else "Addresses in stealer logs"
            aliases = info.get("aliases")
            names = (
                [str(a.get("alias")) for a in aliases if isinstance(a, dict)]
                if isinstance(aliases, list)
                else []
            )
            more = len(names) - SHOWN_ALIASES
            shown = ", ".join(names[:SHOWN_ALIASES]) + (f", and {more} more" if more > 0 else "")
            totals = info.get(field)
            top = (
                ", ".join(f"{name} ({count})" for name, count in list(totals.items())[:5])
                if isinstance(totals, dict)
                else ""
            )
            title = f"{label}: {info.get('accounts')}"
            if isinstance(info.get("credential_accounts"), int):
                title += f", {info.get('credential_accounts')} with sign-in data exposed"
            latest = info.get("latest_breach")
            if isinstance(latest, dict):
                title += f"; latest breach {latest.get('name')} ({latest.get('breach_date')})"
            rows.append((subject, title, shown, top))
    if not rows:
        return
    table = Table(title="Breach exposure (source: Have I Been Pwned, haveibeenpwned.com)")
    for column in ("Domain", "Finding", "Details", "Data types or names"):
        table.add_column(column, overflow="fold")
    for row in rows:
        table.add_row(*(_text(cell) for cell in row))
    console.print(table)
