"""The case report as one HTML file that works offline.

Safety rules (PLAN.md section 12):

- Jinja2 escapes every value. Nothing from a source is marked safe.
- The Content Security Policy allows no script, no network request, no form,
  and no frame, so even a missed escape cannot run code or load anything.
- Only ``http`` and ``https`` URLs become links, with ``rel="noopener
  noreferrer nofollow"``. Anything else is shown as text.
- Control and bidirectional characters are removed from every value, so text
  cannot disguise itself.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from urllib.parse import urlsplit

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape
from markupsafe import Markup, escape
from pydantic import JsonValue

from nos_eye.normalize import is_control_character, strip_control_characters
from nos_eye.report.graph import Graph, legend, render_svg

CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
DATA_PREVIEW = 160


def _finalize(value: object) -> object:
    if isinstance(value, str) and not isinstance(value, Markup):
        return strip_control_characters(value)
    return value


def is_web_url(url: object) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)


def link(url: object, text: object = None) -> Markup:
    """A link for http and https URLs; any other value is escaped text."""
    if url is None:
        return Markup("")
    if not is_web_url(url):
        # Shown in full, so the reader sees what the address really is.
        return escape(strip_control_characters(str(url)))
    shown = strip_control_characters(str(url if text is None else text))
    # Removed, not replaced by spaces: an address has no room for a space.
    href = "".join(char for char in str(url).strip() if not is_control_character(char))
    return Markup('<a href="{}" rel="noopener noreferrer nofollow">{}</a>').format(href, shown)


def compact(data: object) -> str:
    """Finding data as short JSON text, for a table cell."""
    return strip_control_characters(json.dumps(data, ensure_ascii=False, sort_keys=True))


def _environment() -> Environment:
    environment = Environment(
        loader=PackageLoader("nos_eye.report", "templates"),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        finalize=_finalize,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.filters["link"] = link
    environment.filters["compact"] = compact
    return environment


def case_html(report: Mapping[str, JsonValue]) -> str:
    graph = Graph.from_json(report.get("graph"))
    # render_svg escapes every label itself; the markup is built only from the graph.
    svg = Markup(render_svg(graph))
    template = _environment().get_template("case_report.html.j2")
    return template.render(
        r=report,
        csp=CSP,
        svg=svg,
        graph=graph,
        legend=legend(),
        preview=DATA_PREVIEW,
    )
