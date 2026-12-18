"""Dork output: terminal lines, JSON, and a self-contained HTML page of links."""

from __future__ import annotations

import html
from collections.abc import Sequence

from pydantic import JsonValue
from rich.console import Console
from rich.text import Text

from nos_eye.dorks.runner import DorkResult
from nos_eye.normalize import strip_control_characters


def _clean(value: object) -> str:
    return strip_control_characters(str(value))


WITHHELD = (
    "The search API's terms do not allow keeping its results, so only their number is written."
    " Save them with --save on a plan with storage rights."
)


def dork_report(
    results: Sequence[DorkResult],
    *,
    mode: str,
    target: str,
    provider: str | None,
    keep_results: bool = True,
) -> dict[str, JsonValue]:
    """The dork run as JSON. Without `keep_results`, hits are counted, never written."""
    return {
        "version": 1,
        "mode": mode,
        "target": target,
        "provider": provider,
        "results_withheld": None if keep_results else WITHHELD,
        "dorks": [
            {
                "id": result.dork.id,
                "title": result.dork.title,
                "category": result.dork.category,
                "scope": result.dork.scope,
                "why": result.dork.why,
                "query": result.query,
                "outcome": None if result.outcome is None else result.outcome.value,
                "reason": result.reason,
                "links": dict(result.links),
                "result_count": len(result.hits),
                "results": [
                    {"title": hit.title, "url": hit.url, "snippet": hit.snippet}
                    for hit in result.hits
                ]
                if keep_results
                else [],
            }
            for result in results
        ],
    }


def print_dorks(console: Console, results: Sequence[DorkResult]) -> None:
    for result in results:
        dork = result.dork
        header = Text(f"[{dork.id}] ", style="bold")
        header.append(_clean(dork.title))
        header.append(f"  ({dork.category}, {dork.scope})", style="dim")
        console.print(header)
        if result.query is not None:
            console.print(Text("  " + _clean(result.query)))
        if result.links and result.outcome is None:
            line = Text("  ")
            for name, url in result.links.items():
                line.append(name, style=f"link {url}")
                line.append("  ")
            console.print(line)
        if result.outcome is not None:
            style = {"found": "green", "not_found": "dim"}.get(result.outcome.value, "yellow")
            message = result.outcome.value
            if result.reason:
                message += f": {_clean(result.reason)}"
            console.print(Text("  " + message, style=style))
        for hit in result.hits:
            console.print(Text(f"    {_clean(hit.title) or '(no title)'}"))
            console.print(Text(f"    {_clean(hit.url)}", style="cyan"))


def dorks_html(
    results: Sequence[DorkResult],
    *,
    target: str,
    provider: str | None = None,
    keep_results: bool = True,
) -> str:
    """One HTML file, no scripts and no external resources. Every value is escaped.

    With a `provider`, each row also says how its search ended. Hits are listed
    only with `keep_results`; otherwise only their number is written.
    """
    rows = []
    for result in results:
        dork = result.dork
        if result.query is None:
            links = f"<em>skipped: {html.escape(result.reason or '')}</em>"
            query = ""
        else:
            query = f"<code>{html.escape(result.query)}</code>"
            links = " ".join(
                f'<a href="{html.escape(url, quote=True)}" rel="noreferrer noopener"'
                f' target="_blank">{html.escape(name)}</a>'
                for name, url in result.links.items()
            )
        answer = ""
        if provider is not None:
            answer = "" if result.outcome is None else html.escape(result.outcome.value)
            if result.reason and result.query is not None:
                answer += f": {html.escape(result.reason)}"
            if result.hits:
                answer += f"<br>{len(result.hits)} results"
                if keep_results:
                    answer += (
                        "<ul>"
                        + "".join(
                            f'<li><a href="{html.escape(hit.url, quote=True)}"'
                            f' rel="noreferrer noopener" target="_blank">'
                            f"{html.escape(hit.title or hit.url)}</a></li>"
                            for hit in result.hits
                        )
                        + "</ul>"
                    )
            answer = f"<td>{answer}</td>"
        rows.append(
            "<tr>"
            f"<td>{html.escape(dork.category)}</td>"
            f"<td><strong>{html.escape(dork.title)}</strong><br>"
            f"<small>{html.escape(dork.why)}</small></td>"
            f"<td>{query}</td><td>{links}</td>{answer}"
            "</tr>"
        )
    if provider is None:
        title = html.escape(f"Search links for {target}")
        intro = "Each link opens the query in your own browser. nos-eye sent no search requests."
        answer_head = ""
    else:
        title = html.escape(f"Dork results for {target}")
        intro = (
            f"nos-eye ran these queries through the {html.escape(provider)} search API."
            " Each link opens the same query in your own browser."
        )
        if not keep_results:
            intro += " " + html.escape(WITHHELD)
        answer_head = "<th>Answer</th>"
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'\">"
        f"<title>{title}</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:2rem}"
        "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.4rem;"
        "vertical-align:top}code{white-space:pre-wrap}a{margin-right:.6rem}</style>"
        f"</head><body><h1>{title}</h1>"
        f"<p>{intro}</p>"
        "<table><thead><tr><th>Category</th><th>Dork</th><th>Query</th><th>Open in</th>"
        f"{answer_head}</tr></thead><tbody>{''.join(rows)}</tbody></table></body></html>\n"
    )
