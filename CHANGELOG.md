# Changelog

What changed in nos-eye, newest first. The project has no tagged release yet: everything
below is part of the unreleased `0.1.0.dev0`. Sections follow the order the work was merged.

## Unreleased

### Documentation and setup

- The README is now a user guide: what the tool does, a quick start, the commands, the sources, the authorization model, configuration, and the limits. The history that used to fill it lives in this file.
- API keys can be kept in a `.env` file. nos-eye reads `.env` in the current directory, or the file `NOS_EYE_ENV_FILE` names, and takes only the key variables its sources use; a variable already set in the environment wins. Before this, `.env.example` told you to copy it to `.env`, but nothing read that file.
- `.env.example` lists `LEAKIX_API_KEY`, and says which checks `HIBP_API_KEY` turns on.
- New `SECURITY.md` (how to report a vulnerability) and `RESPONSIBLE_USE.md` (who and what the tool may be used on).
- nos-eye is released under the MIT License (`LICENSE`).
- The package carries its license, keywords, classifiers, and project links, and builds with setuptools 77 or newer. CI builds the wheel, installs it in a clean environment, and runs it.
- New release workflow: publishing a GitHub release builds the package and uploads it to PyPI through trusted publishing. `docs/RELEASING.md` has the one-time setup and the steps.
- CI measures test coverage and fails below the floor in `pyproject.toml`. `pytest-cov` joins the development tools.

### Fixes from a full review

Scans and sources

- A source with a slow rate limit no longer freezes a scan. A request that would have to wait more than three minutes for its turn is not sent, and the source is reported `skipped` with the reason. Before, one refused Spamhaus DROP download made every later address wait an hour each.
- The Spamhaus DROP file is fetched once for addresses checked at the same time, and a failed download is remembered for ten minutes instead of being tried again for every address.
- When the request budget runs out part-way, `subdomain-guess`, `lookalike`, and `portscan` keep what they had already found and add a `skipped` line that says how much was left unchecked. Before, the findings were dropped.
- `portscan` reports an address where no probe was answered as `unknown` (a firewall may be dropping them), not as `not_found`.
- `tls-check` goes on to the per-version probes when the default handshake is refused, so a server that speaks only TLS 1.0 or 1.1 is reported instead of skipped.
- `subdomain-guess` drops a guessed name only when all of its addresses are the wildcard's addresses.
- The nuclei process is stopped when its scan is cancelled or fails, not only on a timeout.
- A GitHub account's profile is kept when the follow-up call for its social accounts fails.
- The DEV lookup uses the `by_username` endpoint. The old address read the name as a numeric id, so every name came back `not_found`.
- A profile link that is not a valid URL no longer stops the source that found it, and service pages such as `github.com/orgs/...`, `x.com/intent/...`, or `t.me/joinchat/...` are no longer read as usernames.
- A certificate without a readable expiry date says so in its confidence reason.
- Tor relay records with empty address or flag fields no longer fail the lookup.
- Entries without an `@` in the HIBP stealer-log answer are counted, never stored as they are.

Command line and reports

- Output sent to a file or a pipe is written as UTF-8. On Windows, `nos-eye report --format json > file` failed on the first character outside the system code page and left an empty file.
- A damaged, locked, or read-only database ends with a one-line error and exit code 1, not a traceback.
- Usernames made only of dots are rejected: in a profile address they lead to the site's home page, which every site answered as "found".
- A site's username rule must fit the whole name, not a part of it.
- Line breaks and tabs in text from a source become a space in terminal output instead of gluing words together; left-to-right and right-to-left marks and Unicode line separators are removed like the other direction controls.
- The email summary prints one fact a line again.
- CSV cells that start with spaces followed by `=`, `+`, `-`, or `@` are neutralized too.
- `--out` is checked before the work starts: `dorks --out` accepts only `.html` or `.json`, and missing folders are made.
- `scan username --sites` says which named sites failed their last check, and which names are not username sources.
- An unknown `--category` lists the valid ones. Help texts state the default depth, entity, and request limits and what the request limit counts.
- `nos-eye changes` without `--from` and `--to` compares the newest run that has an earlier run of the same target; before, a first scan of a new target made it compare nothing.
- A run whose process ended without finishing is closed as `failed` the next time nos-eye starts, instead of staying `running` for ever.
- `nos-eye search` and the search page say "only the first N are shown" only when more matches exist than were shown. Before this, a search with exactly N matches said so too.
- `nos-eye purge --expired` says "1 expired finding", not "1 expired findings".

Web UI

- A dork search through a provider shows its run number while it runs ("Run null is scanning" before).
- Requests with a number too large, a wrong type, or a missing field get a 400 or 404 answer, not a 500.
- The findings table stays on its page while a running scan refreshes the data.
- An empty table says that no row matches when a confidence or kind filter is on, instead of saying that no source found anything.
- A page that cannot be loaded or drawn shows a message with a way back, not a blank screen.
- The license list of the web UI builds in a folder whose path has a space.
- When the server stops answering, every page says so and the sidebar no longer shows the last known scan as still running. A page whose refresh fails, for example because its case was deleted in another tab, says that it is out of date.
- On a small screen, the menu closes when the logo or the running-scan link is used.
- The Graph and Entities tabs of a case load again when a running scan adds findings or entities, and when it ends. Before this, only the Findings tab and the counts did.
- An entity page names the checks that got no answer even when the entity has findings; before this, one finding hid them and the entity read as fully checked. Only a source's newest run counts, not a source that has given a finding since, and each line links to its run.
- On the Pivot links page, Back and Forward set the type along with the value; before this the type stayed, so the next lookup asked for the wrong kind. A page that stops asking for data no longer keeps the previous answer or error on screen.
- A request that declares a body over the 64 KiB limit is refused before the body is read, and a body with no declared length is read only up to the limit.
- The dashboard, the entity list, and the entity page count a finding that several scans saw once, as the case page and the report do; before this, a second scan of the same target doubled their numbers. The entity page shows such a finding once, with how many scans saw it and when the first did.
- The license notice of the web UI (`/LICENSES.txt`) covers the whole dependency tree of the bundle, 86 packages, not only the 14 that `package.json` names.

### Live-tested fixes

A deep scan of `example.com`, scans of an IP, an organization, an email address, and a username, and an authorized deep scan of the ProjectDiscovery test host `scanme.sh` with a real nuclei 3.11 install were run against the live sources; what they showed is fixed. Robtex now reads its new single-object JSON answer as well as the old line format. A name that does not exist (NXDOMAIN) is audited as `not_found`, not `error`. A DNS lookup that times out is asked once more before it is an error, and subdomain guessing asks names that timed out during the burst again, one at a time. Kongregate is marked failed in the username site list: every profile URL returns the same page. The web UI loads each page on demand and splits its libraries into separate files, so no file is larger than 300 KB. CI also builds the web UI and fails if the committed build is out of date. New username sources: RubyGems (`rubygems`, the gems a handle owns) and Codeberg (`codeberg`, its public profile). Neither stores an email address.

### More sources from a review of other OSINT tools

An IP scan now reads the address's reverse DNS (`ptr`), looks each name up forward again, and marks only names that point back as confirmed; it also checks the SpamCop Blocking List (`spamcop`). A username scan asks the npm registry which packages the name maintains (`npm`), keeping package names and dates but never the maintainers' email addresses. A deep domain scan looks for registered lookalike domains (`lookalike`): up to 250 typo, homoglyph, hyphen, and top-level-domain variants of the name, checked through the local resolver only. A registered lookalike may belong to the brand owner; it is recorded, never scanned. Sources reviewed and left out, such as Subdomain Center and Docker Hub, are listed with the reason in `docs/sources.md`.

### Active checks for authorized domains

Once a domain is marked authorized in the case scope, a scan also guesses about 150 common subdomains in DNS (`subdomain-guess`, with wildcard detection) and checks whether cloud storage named after the domain exists on Amazon S3, Google Cloud Storage, or Azure, and whether it lists its contents to anyone (`bucket-guess`). A deep scan adds `portscan`: a TCP connect check of 27 common ports on the public addresses of the domain and its hosts, flagging services such as databases or RDP that should rarely face the internet. Nothing is sent over an open connection, no banner is read, and no object is downloaded. On any domain that is not marked authorized these checks are `skipped` with the reason.

### Vulnerability checks for authorized domains

On the same authorized domains a scan checks TLS on port 443 (`tls-check`: accepted versions from TLS 1.0 to 1.3, certificate trust, and expiry) and names the WAF or CDN in front of the home page from one request's headers and cookie names (`waf`). With `LEAKIX_API_KEY` set, `leakix` adds what LeakIX indexed for the domain: exposed services and leak events, without their contents or credentials. A deep scan also runs the nuclei scanner when it is installed (`nuclei`), with detection templates only: exposures, misconfigurations, technologies, takeovers, TLS, and DNS. Intrusive, fuzzing, denial-of-service, brute-force, default-login, and exploit templates are excluded, and so are out-of-band callbacks. No check stores a response body, an extracted value, or a credential.

### Opt-in threat intelligence

Seven keyed sources join a scan only when their key is set: VirusTotal (`VT_API_KEY`), AlienVault OTX (`OTX_API_KEY`), AbuseIPDB (`ABUSEIPDB_API_KEY`), GreyNoise (`GREYNOISE_API_KEY`), URLhaus and ThreatFox (`ABUSECH_AUTH_KEY`), and Google Safe Browsing (`SAFE_BROWSING_API_KEY`). Without keys a scan looks exactly as before. Domains get engine verdicts, community pulses, malware URLs, indicators of compromise, and Safe Browsing listings; addresses get abuse reports and scores; a deep scan adds VirusTotal and GreyNoise for addresses and the name checks for hosts. urlscan.io also takes an optional `URLSCAN_API_KEY`. A lookup tells the service which indicator you asked about, and VirusTotal adds it to its dataset, so leave the keys unset for a case that must stay confidential. All of these free tiers are for non-commercial use. SecurityTrails, CrowdSec, and Shodan host lookups are left out for now; `docs/sources.md` says why.

### Keyless infrastructure and reputation sources

A domain scan now also asks AnubisDB and ip.thc.org for subdomains, Microsoft's public discovery document for the domain's Entra tenant, Tranco for its rank, Spamhaus DBL for a listing, and three filtering resolvers (Quad9, Cloudflare for Families, AdGuard) whether they block the name while their unfiltered twins resolve it. An IP scan adds RIPEstat (the announced prefix, its origin AS, and the abuse contact), Tor relays from Onionoo, and Spamhaus ZEN. Deep scans add passive DNS from Robtex and mnemonic, public urlscan.io scans, SANS ISC (DShield) reports, and the Spamhaus DROP list. `nos-eye scan organization "<legal name>"` (and Organization in the scan dialog) looks the name up in the Global LEI Index (GLEIF); a match is likely, not proof, since names repeat across countries. A Spamhaus refusal, such as a query that came through a public resolver, is `blocked`, never `not listed`. Sources whose terms forbid this use, such as HackerTarget and CleanBrowsing, are left out; `docs/sources.md` lists them with the reason.

### Profile data

A username scan now reads the public profile behind each account, not only whether the name is taken. Nine profile APIs run on every username: Keybase, Bluesky, Mastodon (mastodon.social), DEV, Wikipedia, Hugging Face, Chess.com, Lichess, and Codeforces (Codeberg was added later). GitHub adds its profile and the social accounts the owner listed. When a username site's page holds profile data in a known shape, the same page is read for it (104 extraction schemes, adapted from socid-extractor under MIT); no extra request is sent. Each profile becomes a `profile` finding with the name, bio, location, website, counts, and creation date the owner made public. Links the platform has verified (Keybase proofs, Mastodon fields with a verification date) are `linked_account` findings with confirmed confidence and `proven_identity` findings that tie the name to other usernames and domains; a deep scan follows those to the next profile. Any other link is a lead with weak confidence. Phone-number-like text is removed from free text before it is stored. The gateway can now send POST requests, and the DNS client can ask a named public resolver and read PTR records.

### More detail in the breach exposure checks

Every HIBP breach finding now keeps its title, domain, dates, size, flags, and whether it exposed passwords or other sign-in data. `hibp-domain` joins the domain search with HIBP's public catalog: each breach becomes its own finding with the addresses in it, and the summary counts the addresses whose sign-in data was exposed and names the latest breach. New sources: `hibp-pastes` (public pastes an address was seen in, without the paste's id or link), `hibp-stealer-email` (websites an infostealer captured an address's credentials for; only for an address on an authorized domain), and, in deep domain scans, `hibp-stealer-customers` (how many customer accounts of the domain's website are in stealer logs, counted by email domain; the addresses are not kept).

### Breach exposure checks

Breach exposure checks for early defense, through Have I Been Pwned's official API only. A domain scan now asks HIBP's public breach catalog (`hibp-catalog`, no key) whether the domain's own service was breached. With `HIBP_API_KEY` and the domain marked authorized in the case scope (and verified in your HIBP dashboard), `hibp-domain` lists the addresses on the domain that appear in breaches, and a deep scan adds `hibp-stealer` for addresses in infostealer logs (Pro subscription). Only the part before the @ and the breach or website names are kept; no password, cookie, or other credential is ever stored, and raw leaked data stays out of scope. Without authorization or a key these sources are `skipped` with the reason, never `not_found`. The username sites are now listed by id: `nos-eye sites` (with `--state`, `--search`, and `--json`) and a filterable table on the Sources page, so the ids for `--sites` and the scan dialog's site field are easy to find.

### Dorks in the web UI

The new Dorks page (in the sidebar, or the Dorks button on a case) does what `nos-eye dorks` does: it lists the dorks for a domain, username, email address, or organization, builds the search links without sending anything, or runs the queries through Brave or Mojeek with your own key. Brave results are shown once and never kept; Mojeek results are saved to the case only when you tick Save. The HTML and JSON downloads follow the same rule as `--out`. Where exposure dorks are skipped because the domain is not authorized, the page can mark it authorized after you confirm. The scan dialog now also takes the entity limit for domain and IP scans, and the site ids and sites at once for username scans, like `--max-entities`, `--sites`, and `--concurrency`. Hudson Rock was removed from the username site list: it looks names up in infostealer data, which nos-eye never searches, and the importer now refuses it.

### Web UI redesign

A new web UI, built with React, Tailwind CSS, and shadcn/ui components on Radix. It has one dark, monochrome theme: entity types are told apart by icon and outcomes by filled or hollow marks, never by color alone, and red is kept for errors and deleting. The evidence graph draws itself in, nodes show their type icon, and a selected node pulses; every animation turns off under the system's reduced-motion setting. Tables scroll inside their card on a phone. The username site list was rechecked live: 350 sites verified, 345 failed, none unverified.

### Web UI navigation and search

The web UI has a sidebar, an outcome bar that keeps blocked, unknown, and error apart from not found, and confidence marks on every finding. The start page shows totals, recent scans, and the outcomes of the last 7 days. Each case has an Entities tab, and each entity has its own page with its findings, its relations in both directions, and pivot links. Search (in the sidebar, or `nos-eye search <text>` with `--case` and `--json`) looks through every stored entity and finding; it reads only the local database and sends nothing anywhere. The Pivot links page builds the same links as `nos-eye pivots`.

### More dorks and pivot links

The dork library now has 108 dorks in 13 categories, including cloud hosting, collaboration tools, code and package registries, security programs, and infrastructure. Exposure dorks still run only for domains marked authorized. Search links also open in Brave, Startpage, Mojeek, and Yandex. `nos-eye pivots <kind> <value>` prints links that open a domain, host, IP address, AS number, certificate, email address, username, organization, or URL in public indexes such as crt.sh, Censys, Shodan, VirusTotal, urlscan.io, Hurricane Electric BGP, RIPEstat, PeeringDB, and the Wayback Machine. nos-eye never opens these links; opening one sends the value to that site.

### Deep scans and new sources

`nos-eye scan ip 93.184.216.34 --case <id>` scans an IP address: RDAP, Shodan InternetDB, and the announcing network from Team Cymru's IP-to-ASN DNS service (now also part of every domain scan). `--deep` on `scan domain` and `scan ip` adds CAA, SOA, DNSSEC, MTA-STS, TLS-RPT, BIMI, DKIM, SRV, and CNAME records and the Common Crawl index, and raises the defaults to depth 3, 2,000 entities, and 3,000 requests (values given on the command line still win). `scan username --deep` checks every site, like `--all-sites`. Username scans now also check GitLab.com and Hacker News, and email scans check keys.openpgp.org for keys the owner published. The web UI offers IP and deep scans too. Source rules are in [docs/sources.md](docs/sources.md).

### Phase 8 (web UI)

`nos-eye web` opens a local web UI on http://127.0.0.1:8000 (`--port` to change it): the case list, a case page to start a scan and follow its progress, a findings table with filters, the relation graph, and report downloads (HTML, CSV, JSON). It listens only on 127.0.0.1, refuses any other `Host` header, and every form carries a CSRF token. The UI works offline and with the keyboard alone. One scan runs at a time; stopping the server marks a running scan interrupted and keeps what it found.

### Phase 7 (reports)

`nos-eye report <case> --format html --out report.html` writes one HTML file that opens offline: a summary, every finding with its evidence, stored and inferred relations, a relation graph, the sources that could not be checked and why, and the method. `--format csv` (with `--table findings|relations|not-checked`) and `--format json` export the same data. Correlation rules link hosts that share an IP, domains named on one certificate, and domains with the same name server, and flag hosts seen only in old records; CDN, shared-hosting, and large DNS-provider infrastructure is never counted as evidence, and the rejected candidates are listed with the reason.

### Phase 6 (email)

`nos-eye scan email someone@example.com --case <id>` checks the address syntax, the domain's MX, SPF, and DMARC records, the public Gravatar profile, and, with `HIBP_API_KEY`, the names of known breaches from Have I Been Pwned. No mail is sent and no login, sign-up, or password-reset page is contacted.

### Phase 5 (dorks)

`nos-eye dorks domain example.com --case <id>` prints search links for 37 dorks and sends nothing; `--out links.html` writes them as a page. `--mode api --provider brave|mojeek` runs them through a search API with your own key. Exposure dorks (open directories, config files, admin pages) run only for a domain marked authorized in the case scope. `nos-eye dorks list` shows every dork.

### Phase 4 (username scan)

`nos-eye scan username sample --case <id>` checks GitHub and the verified sites in the username site list, and lists the accounts that use the name. Sites that blocked the check are listed separately and are never reported as "not found".

### Phase 3 (domain scan)

`nos-eye scan domain example.com --case <id>` queries DNS, crt.sh, RDAP, the Wayback Machine, and Shodan InternetDB (Cert Spotter only when crt.sh fails), stores every finding with its source and time, and prints a summary. `--out report.json` writes the full JSON report. Exit code 3 means some sources failed or a budget limit was reached. Source rules are in [docs/sources.md](docs/sources.md).
