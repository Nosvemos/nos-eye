# nos-eye

[![CI](https://github.com/Nosvemos/nos-eye/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Nosvemos/nos-eye/actions/workflows/ci.yml)
[![Coverage: at least 95%](https://img.shields.io/badge/coverage-%E2%89%A595%25-brightgreen)](#development)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Evidence-based OSINT.** Give nos-eye a domain, an IP address, a username, an email address, or an organization name. It asks open sources and official APIs, keeps every finding with its source, time, link, and confidence, and tells you plainly which sources it could *not* check.

![The nos-eye web UI: a case with its findings, each with a confidence and its evidence](docs/images/web-ui-case.png)

Most OSINT tools print a list of hits. What they leave out matters as much as what they show: a site that blocked the request looks the same as a site with no account, and a source that timed out looks the same as a source with no record. nos-eye is built around that difference.

- **Every finding has evidence.** Source, time, link, a confidence (`confirmed`, `likely`, or `weak`), and the reason for that confidence.
- **"Not found" is never a guess.** Each source call ends in one of six outcomes: `found`, `not_found`, `blocked`, `unknown`, `error`, or `skipped`. A source that blocked the tool or failed is never shown as "no result", and the exit code says when the picture is incomplete.
- **Sources are used on their own terms.** Each source declares its rate limit, whether its answers may be stored, and its commercial-use rule. The tool enforces the first two and shows the third. See [docs/sources.md](docs/sources.md).
- **Active checks need your word.** Anything that touches the target itself runs only on a domain you mark as authorized.
- **Local and single-user.** One SQLite file on your machine, a command line, and a web UI that listens on `127.0.0.1` only. No account, no telemetry, no cloud.

nos-eye is for auditing your own footprint and for assessments you are permitted to do. Read [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) before pointing it at anything that is not yours.

## Contents

- [Quick start](#quick-start)
- [What you can scan](#what-you-can-scan)
- [Outcomes and confidence](#outcomes-and-confidence)
- [Passive sources and authorized checks](#passive-sources-and-authorized-checks)
- [Commands](#commands)
- [Web UI](#web-ui)
- [Reports](#reports)
- [Sources and API keys](#sources-and-api-keys)
- [Limits](#limits)
- [Data and retention](#data-and-retention)
- [What nos-eye does not do](#what-nos-eye-does-not-do)
- [Development](#development)
- [Project status and license](#project-status-and-license)

## Quick start

You need Python 3.12 or newer and git. nos-eye is not on PyPI yet; install it from the repository:

```sh
pipx install git+https://github.com/Nosvemos/nos-eye.git
```

Without pipx, use `pip install git+https://github.com/Nosvemos/nos-eye.git` in a virtual environment of your own.

Every scan belongs to a case, and every case needs a purpose:

```sh
nos-eye case create "Own domain audit" --purpose "self-audit of example.com"
nos-eye scan domain example.com --case 1
nos-eye report 1 --format html --out report.html
nos-eye web
```

`case create` prints the case ID to use with `--case`. The scan prints which sources answered, what was found, and which sources could not be checked and why. `report` writes one HTML file that opens offline. `web` serves the same case in the browser at http://127.0.0.1:8000/.

No API key is needed for any of this. Keys only add sources; see [Sources and API keys](#sources-and-api-keys).

## What you can scan

| Target | Command | What it looks at |
|---|---|---|
| Domain | `nos-eye scan domain example.com --case 1` | DNS records, SPF and DMARC, certificate transparency (crt.sh, with Cert Spotter as the fallback), registration data (RDAP), archived URLs (Wayback), passive subdomain lists, the Microsoft Entra tenant, the Tranco rank, Spamhaus DBL, filtering resolvers, and the HIBP breach catalog. Hosts and addresses it finds are followed up to the depth limit. |
| IP address | `nos-eye scan ip 93.184.216.34 --case 1` | Registration data (RDAP), the announcing network (Team Cymru and RIPEstat), Shodan InternetDB, reverse DNS, the Tor relay list, Spamhaus ZEN, and SpamCop. Nothing is sent to the address itself. |
| Username | `nos-eye scan username sample --case 1` | GitHub, GitLab, and thirteen other public profile APIs, plus the verified sites of a 671-site list. A found account means the name is taken there, not that it belongs to the same person. |
| Email address | `nos-eye scan email me@example.com --case 1` | Syntax, the domain's MX, SPF, and DMARC, Gravatar, keys.openpgp.org, and, with a key, Have I Been Pwned. No mail is sent, and no login, sign-up, or password-reset form is touched. |
| Organization | `nos-eye scan organization "Example Holdings Ltd" --case 1` | The Global LEI Index (GLEIF), by legal name. |

`--deep` on a domain or IP scan adds more sources (extra DNS records, Common Crawl, Robtex, mnemonic passive DNS, urlscan.io, lookalike domains, SANS ISC, Spamhaus DROP), follows one step further, and raises the limits. On a username scan it also checks the sites that are not verified.

Two more tools build on the same data and send nothing by themselves:

- `nos-eye dorks domain example.com --case 1` builds search links from a library of 108 dorks in 13 categories. You open the links yourself. `--mode api --provider brave|mojeek` runs them through a search API with your own key instead. nos-eye never scrapes a search engine's result pages.
- `nos-eye pivots domain example.com` prints links that open a value in public indexes such as crt.sh, Shodan, and VirusTotal.

## Outcomes and confidence

Every call to a source ends in exactly one outcome:

| Outcome | Meaning |
|---|---|
| `found` | The source answered and had something. |
| `not_found` | The source answered and had nothing. |
| `blocked` | The source refused: a rate limit, bot protection, or a 401 or 403. |
| `unknown` | The source answered, but the answer could not be read as a yes or a no. |
| `error` | The call failed: a timeout, a network error, or an unexpected status. |
| `skipped` | The call was not made, and the report says why: no key, not authorized, out of budget, or not applicable. |

Only `not_found` means "no". Reports list everything else under "not checked", with the reason, so an empty result can be told apart from a missing one.

Every finding carries a confidence and the reason for it:

| Confidence | Meaning |
|---|---|
| `confirmed` | Read from an authoritative source, such as a DNS answer or a registry. |
| `likely` | One strong signal, such as a name on a current certificate. |
| `weak` | Indirect or old data, such as an expired certificate or an archived page. Check it before relying on it. |

Relations the tool infers itself (two hosts on one address, two domains on one certificate, a shared name server) are shown separately from what sources reported, with the rule that produced them. Candidates behind a CDN, shared hosting, or a large DNS provider are excluded and listed with the reason.

Exit codes: `0` success, `1` error, `2` incorrect usage, `3` partial result (the scan finished, but some sources failed or a limit cut it short).

## Passive sources and authorized checks

By default nos-eye only reads what third parties already publish about a target. It does not contact the target's own servers, apart from ordinary DNS lookups.

Some checks do touch the target. They run only on a domain you have marked as authorized in the case scope:

```sh
nos-eye scope add 1 domain example.com --authorized
```

`--authorized` is your statement that you own the target or have permission to assess it. With it, a domain scan adds:

| Check | What it does |
|---|---|
| `subdomain-guess` | Looks up 158 common subdomain names in DNS, with wildcard detection. |
| `bucket-guess` | Checks whether cloud storage named after the domain exists. It does not list or read contents. |
| `tls-check` | TLS versions accepted on port 443, certificate trust, and expiry. |
| `waf` | Names the WAF or CDN in front of the home page from the response headers of one request. |
| `portscan` (deep) | A TCP connect check of common ports. |
| `nuclei` (deep) | A [nuclei](https://github.com/projectdiscovery/nuclei) scan with detection templates only. nuclei must be installed separately; `NOS_EYE_NUCLEI` names the program if it is not on `PATH`. |
| `leakix` (key) | Looks the domain up in LeakIX. |
| `hibp-domain` (key) | Have I Been Pwned's domain search, for a domain you have verified in your HIBP dashboard. |
| `hibp-stealer`, `hibp-stealer-customers` (key, deep) | Have I Been Pwned's stealer-log searches for the domain: only counts, email domains, and site names are kept. |
| `hibp-stealer-email` (key) | On an email scan: the sites whose sign-in for the address appears in stealer logs. The address's domain must be authorized. |

Without `--authorized` each of these is reported as `skipped`, with the reason. Exposure dorks follow the same rule. There are no exploit payloads, no fuzzing, no login attempts, and no denial-of-service checks anywhere in the tool.

## Commands

| Command | Purpose |
|---|---|
| `nos-eye case create NAME --purpose TEXT [--expires 90d] [--authorization-note TEXT]` | Create a case. |
| `nos-eye case list` | List cases. |
| `nos-eye case extend CASE [--expires 90d]` | Keep a case for longer. |
| `nos-eye case delete CASE [--yes]` | Delete a case and everything collected for it. |
| `nos-eye scope add CASE KIND VALUE [--authorized]` | Add a value to the case scope. |
| `nos-eye scope list CASE` | Show the scope of a case. |
| `nos-eye scan domain\|ip\|username\|email\|organization VALUE --case CASE` | Scan a target. `--out FILE` also writes the run as JSON. |
| `nos-eye dorks domain\|username\|email\|organization VALUE --case CASE` | Build search links, or run them through a search API. |
| `nos-eye dorks list` | List every dork. |
| `nos-eye report CASE [--format html\|csv\|json] [--out FILE]` | Report everything a case holds. |
| `nos-eye changes CASE [--from RUN] [--to RUN]` | Show what changed between two runs of the same target. |
| `nos-eye search TEXT [--case CASE]` | Search what earlier scans stored. Sends nothing. |
| `nos-eye pivots KIND VALUE` | Print links that open a value in public indexes. Sends nothing. |
| `nos-eye sources` | List every source: status, whether its key is set, rate limit, and terms. |
| `nos-eye sites [--state verified\|unverified\|failed] [--search TEXT]` | List the username sites, for `scan username --sites`. |
| `nos-eye web [--port 8000]` | Open the local web UI. |
| `nos-eye purge --expired` | Delete expired cases and findings past their source's storage period. |

`--db FILE` before the command, or the `NOS_EYE_DB` variable, chooses the database file. Every command has `--help`. `changes`, `search`, `sources`, `sites`, and `pivots` take `--json`; `report` takes `--format json`.

`nos-eye changes` compares the newest run that has an earlier run of the same target with that earlier run; `--from` and `--to` choose other runs. A finding counts as gone only if its source answered in the newer run. If the source was blocked or skipped, the finding is listed as not rechecked, with the reason.

## Web UI

```sh
nos-eye web
```

The web UI shows the same cases as the command line: start and follow scans, filter findings, open an entity to see its evidence, browse the relation graph, see which sources were not fully checked, compare runs, build dorks and pivot links, and download reports.

It listens on `127.0.0.1` only, and there is no option to change that. It checks the `Host` header and uses CSRF protection, so another site open in your browser cannot drive it. It has no login because it is not meant to be reachable by anyone else: do not put it behind a reverse proxy.

## Reports

```sh
nos-eye report 1 --format html --out report.html
nos-eye report 1 --format json --out report.json
nos-eye report 1 --format csv --table findings --out findings.csv
```

The HTML report is one self-contained file: a summary, every finding with its evidence, recorded and inferred relations, a relation graph, the sources that could not be checked and why, and the method. CSV has one table per file: `findings`, `relations`, or `not-checked`.

Text from outside sources is treated as untrusted everywhere: it is escaped in HTML, only `http` and `https` links are clickable, CSV cells that a spreadsheet would run as a formula are neutralized, and control characters and text-direction marks are removed from terminal output.

## Sources and API keys

```sh
nos-eye sources
```

lists every source with its status, whether its key is set (never the key itself), its rate limit, storage rule, commercial-use rule, and recent outcomes. [docs/sources.md](docs/sources.md) records the rules of each source, with links to the pages they were taken from. Many free tiers forbid commercial use; check that file before using nos-eye for paid work.

Most sources need no key. Keys add sources or raise limits:

| Variable | What it does |
|---|---|
| `GITHUB_TOKEN` | Optional. Raises the GitHub API limit. A token with no scopes is enough. |
| `GRAVATAR_API_KEY` | Optional. Raises the Gravatar profile limit. |
| `URLSCAN_API_KEY` | Optional. Uses your own urlscan.io quota. |
| `HIBP_API_KEY` | Turns on the Have I Been Pwned checks for email addresses and authorized domains. |
| `VT_API_KEY`, `OTX_API_KEY`, `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `ABUSECH_AUTH_KEY`, `SAFE_BROWSING_API_KEY` | Opt-in threat intelligence: VirusTotal, AlienVault OTX, AbuseIPDB, GreyNoise, URLhaus and ThreatFox, and Google Safe Browsing. Each joins a scan only when its key is set. On an IP address, VirusTotal and GreyNoise also need `--deep`. |
| `LEAKIX_API_KEY` | Turns on the LeakIX lookup for authorized domains. |
| `BRAVE_API_KEY`, `MOJEEK_API_KEY` | Needed only for `dorks --mode api`. |

Looking an indicator up tells that service about it. Leave the threat-intelligence keys unset for a case that must stay quiet.

Set keys as environment variables, or put them in a `.env` file:

```sh
cp .env.example .env
```

nos-eye reads `.env` from the directory you run it in, or the file named by `NOS_EYE_ENV_FILE`. It takes only the key variables above from that file, and a variable that is already set in the environment wins. Keys are never written to the database, logs, or reports, and are redacted from error messages. Never commit a real key.

## Limits

A scan is bounded in three ways, so a large target cannot run away:

| Limit | Default | With `--deep` | Option |
|---|---|---|---|
| Depth: steps followed from the target | 2 | 3 | `--depth` |
| Entities recorded | 500 | 2,000 | `--max-entities` |
| Requests: HTTP requests, DNS lookups, and probes | 1,000 | 3,000 | `--max-requests` |

When a limit is reached the scan stops asking, keeps what it found, says which limit it was, and exits with code 3. A domain with many subdomains reaches the default limits; raise them or use `--deep` for a fuller picture. Hosts and addresses outside the case scope are recorded but not scanned.

Every request goes through one gateway. It resolves names itself and refuses private, loopback, and other non-public addresses, allows each source only its own hosts, applies the source's rate limit, honors `Retry-After`, caps response size and time, and records the host of every call in the run's audit log.

## Data and retention

Everything is stored in one SQLite file: `%LOCALAPPDATA%\nos-eye\nos-eye.db` on Windows, `~/.config/nos-eye/nos-eye.db` on Linux, `~/Library/Application Support/nos-eye/nos-eye.db` on macOS. Use `--db` or `NOS_EYE_DB` for another file.

- Every case needs a purpose and expires, after 90 days unless `--expires` says otherwise.
- nos-eye warns about expired cases each time it starts. `nos-eye purge --expired` deletes them, and deletes findings whose source allows keeping them only for a time.
- Deleting a case deletes everything collected for it.
- Raw responses are not kept. There is no response cache; every scan asks again.

If you use nos-eye on other people's data, data protection law such as GDPR and KVKK applies to you, including for data that is publicly available. See [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

## What nos-eye does not do

These are design limits, not missing features:

- No bypassing of CAPTCHAs, logins, paywalls, or bot protection; no browser impersonation; no proxy rotation.
- No scraping of search engine result pages.
- No probing of accounts through login, sign-up, or password-reset forms.
- No breach dumps, combo lists, or infostealer logs. Breach exposure is checked only through the official Have I Been Pwned API, and only breach names, dates, and data types are kept: never passwords or other credentials.
- No home addresses, phone numbers, national IDs, or information about relatives.
- No exploitation, fuzzing, denial of service, or login attempts.

## Development

```sh
git clone https://github.com/Nosvemos/nos-eye.git
cd nos-eye
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

All of these must pass. CI runs them on Windows and Linux:

```sh
ruff check .
ruff format --check .
mypy --strict src
python tools/check_language.py
pytest
```

`pytest --cov` also measures how much of the code the tests run, and fails below the floor set in `pyproject.toml`. CI runs it that way.

Unit tests never touch the network; a test that tries fails. `pytest -m live` runs the tests that send real requests.

The built web UI is committed in `src/nos_eye/web/static/app`, so running nos-eye needs no Node.js. To change the UI, edit `frontend/` and rebuild with Node.js 22.12 or newer (CI uses Node.js 24):

```sh
cd frontend
npm ci
npm run build
```

Commit the rebuilt files with your change; CI fails when the committed build is out of date. The build also writes `LICENSES.txt`, the licenses of every bundled package, which the UI serves at `/LICENSES.txt`.

How the code is laid out:

| Path | What is there |
|---|---|
| `src/nos_eye/cli.py`, `src/nos_eye/web/` | The two front ends. Both call the service layer. |
| `src/nos_eye/service.py`, `src/nos_eye/engine.py` | Cases, scope, and the scan loop. |
| `src/nos_eye/connectors/` | One connector per source. A connector reaches the network only through the gateway and returns results; it never writes to the database. |
| `src/nos_eye/net/` | The gateway: address checks, rate limits, DNS, TLS and TCP probes, redaction. |
| `src/nos_eye/store/` | The SQLite schema and queries. |
| `src/nos_eye/correlate.py` | The rules that infer relations. |
| `src/nos_eye/report/` | HTML, CSV, JSON, and terminal reports. |
| `src/nos_eye/dorks/`, `src/nos_eye/username/`, `src/nos_eye/profile/` | The dork library, the username site list, and profile readers. |
| `frontend/` | The web UI source (React, Tailwind CSS, shadcn/ui). |

[docs/PLAN.md](docs/PLAN.md) has the design and the reasons behind it, [AGENTS.md](AGENTS.md) the working rules for contributors, human or AI, and [CHANGELOG.md](CHANGELOG.md) the history. [docs/RELEASING.md](docs/RELEASING.md) describes how a release is made. To add a source, follow "Adding a source" in AGENTS.md: read the source's terms first and record them in `docs/sources.md`.

Report security problems as described in [SECURITY.md](SECURITY.md).

## Project status and license

nos-eye is at `0.1.0.dev0`: it works and is tested, but it has no release yet, and commands and the database schema may still change.

nos-eye is released under the [MIT License](LICENSE). The licenses of the bundled third-party code and data are listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). The license covers the code; what you may do with a source's answers is set by that source's terms, which [docs/sources.md](docs/sources.md) records.
