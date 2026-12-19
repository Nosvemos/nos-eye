"""The case report as CSV tables.

A spreadsheet runs a cell that starts with ``=``, ``+``, ``-``, or ``@`` as a
formula, so such cells get a leading apostrophe (PLAN.md section 12). Tab and
carriage return are treated the same way, as OWASP recommends.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping, Sequence
from enum import StrEnum

from pydantic import JsonValue

from nos_eye.normalize import strip_control_characters

FORMULA_STARTS = ("=", "+", "-", "@")


class CsvTable(StrEnum):
    FINDINGS = "findings"
    RELATIONS = "relations"
    NOT_CHECKED = "not-checked"


def neutralize(value: object) -> str:
    """One safe CSV cell."""
    if value is None:
        return ""
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, dict | list):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    else:
        text = str(value)
    # Strip first, so a hidden control character cannot hide a formula behind it.
    text = "\n".join(strip_control_characters(line) for line in text.split("\n"))
    # Spreadsheets skip leading spaces before they decide a cell is a formula.
    if text.lstrip().startswith(FORMULA_STARTS):
        text = "'" + text
    return text


def _items(report: Mapping[str, JsonValue], key: str) -> list[dict[str, JsonValue]]:
    value = report.get(key)
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _write(header: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(header)
    for row in rows:
        writer.writerow([neutralize(cell) for cell in row])
    return buffer.getvalue()


def case_csv(report: Mapping[str, JsonValue], table: CsvTable = CsvTable.FINDINGS) -> str:
    if table is CsvTable.FINDINGS:
        return _write(
            (
                "id",
                "entity",
                "entity_type",
                "source",
                "kind",
                "confidence",
                "confidence_reason",
                "evidence_url",
                "fetched_at",
                "data",
            ),
            (
                (
                    f.get("id"),
                    f.get("entity"),
                    f.get("entity_type"),
                    f.get("source"),
                    f.get("kind"),
                    f.get("confidence"),
                    f.get("confidence_reason"),
                    f.get("evidence_url"),
                    f.get("fetched_at"),
                    f.get("data"),
                )
                for f in _items(report, "findings")
            ),
        )
    if table is CsvTable.RELATIONS:
        stored = (
            (r.get("from"), r.get("type"), r.get("to"), "stored", "", "", r.get("finding"))
            for r in _items(report, "relations")
        )
        inferred = (
            (
                " | ".join(str(m) for m in members)
                if isinstance(members := c.get("members"), list)
                else "",
                c.get("rule"),
                c.get("via"),
                "inferred",
                c.get("confidence"),
                c.get("reason"),
                " ".join(str(e) for e in ev) if isinstance(ev := c.get("evidence"), list) else "",
            )
            for c in _items(report, "inferred")
        )
        return _write(
            ("from", "type", "to", "origin", "confidence", "reason", "evidence_findings"),
            [*stored, *inferred],
        )
    return _write(
        ("source", "statuses", "failed_calls", "calls", "reasons"),
        (
            (
                s.get("name"),
                s.get("statuses"),
                s.get("failed_calls"),
                s.get("calls"),
                " | ".join(str(r) for r in reasons)
                if isinstance(reasons := s.get("reasons"), list)
                else "",
            )
            for s in _items(report, "not_checked")
        ),
    )
