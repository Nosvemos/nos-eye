"""Build src/nos_eye/username/data/sites.json from Sherlock and Maigret data.

Download the two data files yourself (pin a commit), then run, for example:

    python tools/import_sites.py \
        --sherlock data.json --sherlock-commit <sha> \
        --maigret maigret-data.json --maigret-commit <sha>

Entries that did not change keep their verification state. Every new or
changed entry starts as `unverified`; run tools/check_sites.py next.
This tool reads local files only and sends no network requests.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from nos_eye.username.importer import DEFAULT_MAX_RANK, build_site_list
from nos_eye.username.schema import SITES_PATH, load_sites, save_sites


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sherlock", type=Path, help="Sherlock's data.json")
    parser.add_argument("--sherlock-commit", default="")
    parser.add_argument("--maigret", type=Path, help="Maigret's resources/data.json")
    parser.add_argument("--maigret-commit", default="")
    parser.add_argument("--max-rank", type=int, default=DEFAULT_MAX_RANK)
    parser.add_argument("--out", type=Path, default=SITES_PATH)
    args = parser.parse_args(argv)
    if args.sherlock is None and args.maigret is None:
        parser.error("Give --sherlock, --maigret, or both.")
    inputs = ((args.sherlock, args.sherlock_commit), (args.maigret, args.maigret_commit))
    for path, commit in inputs:
        if path is not None and len(commit) != 40:
            parser.error("Pin each data file to the full 40-character commit it came from.")

    def read(path: Path | None) -> dict[str, object] | None:
        if path is None:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            parser.error(f"{path} is not a JSON object.")
        return data

    existing = load_sites(args.out) if args.out.exists() else None
    sites, report = build_site_list(
        sherlock=read(args.sherlock),
        sherlock_commit=args.sherlock_commit,
        maigret=read(args.maigret),
        maigret_commit=args.maigret_commit,
        existing=existing,
        max_rank=args.max_rank,
    )
    save_sites(sites, args.out)
    for project, count in sorted(report.imported.items()):
        print(f"imported {count} from {project}")
    for reason, count in report.skipped.most_common():
        print(f"skipped {count}: {reason}")
    print(f"{len(sites.sites)} sites written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
