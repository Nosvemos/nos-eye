"""Verify username sites against the real sites. This sends real requests.

Each checked site gets two GET requests (its known username and a random one),
plus redirects. With --false-positives N, each verified site gets N more
requests with random usernames. Say how many sites will be contacted and get
the project owner's approval before running it (AGENTS.md).

    python tools/check_sites.py --limit 100            # unverified sites only
    python tools/check_sites.py --ids reddit,gitlab
    python tools/check_sites.py --recheck-failed
    python tools/check_sites.py --false-positives 5    # verified sites only
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from nos_eye.net.clock import SystemClock
from nos_eye.net.dns import DnsResolver
from nos_eye.net.gateway import Gateway
from nos_eye.username.schema import SITES_PATH, Site, SiteList, load_sites, save_sites
from nos_eye.username.verify import SiteCheck, false_positive_check, verify_sites


def _show(check: SiteCheck) -> None:
    outcomes = ", ".join(outcome.value for outcome in check.outcomes)
    print(f"{check.site.health.state:10} {check.site.id:32} [{outcomes}] {check.note}", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sites", type=Path, default=SITES_PATH)
    parser.add_argument("--ids", help="Comma-separated site ids to check.")
    parser.add_argument("--limit", type=int, help="Check at most this many sites.")
    parser.add_argument("--recheck-failed", action="store_true")
    parser.add_argument("--false-positives", type=int, metavar="N")
    parser.add_argument(
        "--concurrency", type=int, default=16, help="Sites checked at the same time."
    )
    parser.add_argument("--dry-run", action="store_true", help="Only list the sites.")
    args = parser.parse_args(argv)

    site_list = load_sites(args.sites)
    if args.ids:
        wanted = set(args.ids.split(","))
        chosen = [site for site in site_list.sites if site.id in wanted]
    elif args.false_positives:
        chosen = list(site_list.verified())
    else:
        states = {"unverified", "failed"} if args.recheck_failed else {"unverified"}
        chosen = [site for site in site_list.sites if site.health.state in states]
    if args.limit is not None:
        chosen = chosen[: args.limit]
    per_site = args.false_positives or 2
    print(f"{len(chosen)} sites, about {len(chosen) * per_site} requests.", flush=True)
    if args.dry_run or not chosen:
        return 0

    async def run() -> list[SiteCheck]:
        clock = SystemClock()
        async with Gateway(resolver=DnsResolver(), clock=clock) as gateway:
            if args.false_positives:
                return await false_positive_check(
                    gateway, chosen, clock, names=args.false_positives, progress=_show
                )
            return await verify_sites(
                gateway, chosen, clock, concurrency=args.concurrency, progress=_show
            )

    checks = asyncio.run(run())
    updated: dict[str, Site] = {check.site.id: check.site for check in checks}
    sites = tuple(updated.get(site.id, site) for site in site_list.sites)
    save_sites(SiteList(attribution=site_list.attribution, sites=sites), args.sites)
    states = [site.health.state for site in sites]
    print(
        f"verified {states.count('verified')}, failed {states.count('failed')}, "
        f"unverified {states.count('unverified')}"
    )
    if args.false_positives:
        found = [check.site.id for check in checks if check.site.health.state == "failed"]
        print(f"sites that reported a random username as found: {found or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
