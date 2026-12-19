# nos-eye: Project Plan

This document is written for the AI agent that will build nos-eye from scratch. The working rules are in [AGENTS.md](../AGENTS.md). Facts about external sources were checked on 17 December 2026. Anything that was not checked is marked as such.

## 1. What we are building

nos-eye is an OSINT tool that collects information from open sources, stores every finding with its evidence, and shows how the findings relate. The user provides a domain, IP address, username, or email address. The tool queries the relevant sources and produces a single report.

It differs from existing tools in three ways:

1. **Every finding has evidence.** The source, time, URL, and confidence are recorded.
2. **"Not found" and "could not check" are separate.** A source that blocks us or fails is never shown as "no result".
3. **Source rules live in code.** Each source declares its rate limit, storage permission, and commercial-use restriction, and the system enforces them.

### Scope

| In scope | Out of scope |
|---|---|
| Domains, subdomains, DNS, certificates, IPs | Home addresses, phone numbers, national IDs, relatives |
| Which sites a username appears on | Automatic dossiers on individuals |
| Email: domain configuration, Gravatar, HIBP | Probing accounts through password-reset or sign-up forms |
| Breach exposure of your own domain through HIBP's official API (authorized domains only) | Passwords, cookies, or other credentials from breaches or stealer logs |
| Generating dorks and running them through official APIs | Scraping Google result pages |
| Public pages and official APIs | Bypassing CAPTCHAs, logins, or bot protection |
| | Downloading, storing, or searching leaked databases, combo lists, or stealer logs directly |
| Active and vulnerability checks of your own domains: subdomain guessing, cloud bucket-name guessing, a TCP connect check of common ports, a TLS check, WAF detection, a nuclei detection scan, and LeakIX (authorized domains only) | Exploit payloads, fuzzing, denial of service, login attempts, full port ranges |

The "Out of scope" column is permanent. The agent must not add these features on its own initiative.

### Assumptions

- The main use is examining the external surface of organizations the owner controls or is authorized to assess, and the owner's own digital footprint. This holds until the project owner says otherwise.
- The tool is single-user and runs locally.
- The project is for personal, non-commercial use (owner's decision, 17 December 2026). Free sources that forbid commercial use are therefore allowed.
- The project is English only. See "Language" in [AGENTS.md](../AGENTS.md).

## 2. How to use the reference projects

The code is written from scratch. The projects below are sources of ideas and data.

| Project | License | What may be taken |
|---|---|---|
| [Sherlock](https://github.com/sherlock-project/sherlock) | MIT | Site data, with attribution. 481 sites. |
| [Maigret](https://github.com/soxoj/maigret) | MIT | Site data and forum-engine templates, with attribution. 28,490 entries; 23,107 rely on shared engines such as phpBB and Discourse, and 1,035 are disabled. |
| [socid-extractor](https://github.com/soxoj/socid-extractor) | MIT | Profile extraction schemes (which page shape holds which field), converted to nos-eye's own data file with attribution. The extraction code is written from scratch. |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | MIT | Source ideas. The modules folder holds 233 files. |
| [subfinder](https://github.com/projectdiscovery/subfinder) | MIT | Passive subdomain sources |
| [Amass](https://github.com/owasp-amass/amass) | Apache 2.0 | Ideas for the entity and relation model |
| [theHarvester](https://github.com/laramies/theHarvester) | GPL-2.0 | Only which sources it queries. Do not copy code or files. |
| [recon-ng](https://github.com/lanmaster53/recon-ng), [holehe](https://github.com/megadose/holehe), [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) | GPL-3.0 | Ideas only |
| [GHunt](https://github.com/mxrch/GHunt) | AGPL-3.0 | Ideas only |
| [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) | CC BY-SA 4.0 | Do not add its data to the repo, because it must be shared under the same license. The project is archived; the final dataset has 691 sites, dated 9 November 2026. |
| [awesome-osint](https://github.com/jivoi/awesome-osint) | CC BY-SA 4.0 | Read it to discover sources. Do not copy the list. |

Rules:

- When MIT-licensed data is imported, add the project name, commit, copyright notice, and license text to `THIRD_PARTY_LICENSES.md`.
- Every imported site entry carries its origin in the `source` field.
- Do not copy code, regex lists, or data files from GPL or AGPL projects. Do not paraphrase their code either; write each connector from the source's official API documentation.

## 3. Technology

| Area | Choice | Reason |
|---|---|---|
| Language | Python 3.12 | Already installed, broad library support for OSINT |
| HTTP | `httpx` (async) | Concurrent requests, easy to mock |
| DNS | `dnspython` | Async resolution, all record types |
| Validation | `pydantic` v2 | Data models and file schemas |
| Command line | `typer` + `rich` | Typed commands, readable tables |
| Database | SQLite through the standard `sqlite3` module | No setup, single file |
| Reports | `jinja2` | HTML with automatic escaping |
| Web UI | FastAPI JSON API + React, Tailwind CSS, shadcn/ui (Radix) | The project owner chose a component framework over Jinja2 + HTMX after Phase 8. The built files are committed, so installing nos-eye needs no Node.js. |
| Quality | `pytest`, `respx`, `ruff`, `mypy --strict` | Offline tests, formatting, and type checks |

Neo4j, Redis, Celery, and Docker are not used. Relations are stored in a SQLite table. Only a measured need changes this decision.

## 4. Architecture

```
CLI / Web
   |
Service layer       create case, scan, report, delete
   |
Engine              which connectors run, depth, budget
   |
Connectors          crtsh, rdap, dns, wayback, username, ...
   |
Network gateway     rate limits, SSRF protection, audit log (no response cache)
   |
External sources

Engine --> Store (SQLite) --> Correlation --> Report
```

The CLI and the web UI call the same service layer. Connectors reach the network only through the gateway and never write to the database; they return findings and the engine stores them.

### Folder structure

```
nos-eye/
├── AGENTS.md
├── README.md
├── THIRD_PARTY_LICENSES.md
├── pyproject.toml
├── docs/
│   ├── PLAN.md
│   └── sources.md            # rules for each source and the date checked
├── src/nos_eye/
│   ├── cli.py
│   ├── service.py
│   ├── config.py
│   ├── models.py             # Entity, Finding, Relation, Case
│   ├── normalize.py
│   ├── engine.py
│   ├── correlate.py
│   ├── net/
│   │   ├── gateway.py        # the only HTTP exit
│   │   ├── guard.py          # SSRF and redirect checks
│   │   ├── limiter.py
│   │   └── dns.py
│   ├── store/
│   │   ├── db.py
│   │   └── migrations/
│   ├── connectors/
│   │   ├── base.py
│   │   └── <source>.py
│   ├── username/
│   │   ├── schema.py
│   │   ├── checker.py
│   │   └── data/sites.json
│   ├── dorks/
│   │   ├── schema.py
│   │   ├── render.py
│   │   ├── providers/
│   │   └── data/*.yaml
│   ├── report/
│   └── web/                  # Phase 8
├── tools/
│   ├── import_sites.py
│   ├── check_sites.py
│   └── check_language.py
└── tests/
    ├── fixtures/
    ├── unit/
    └── live/                 # not run by default
```

## 5. Data model

| Table | Fields |
|---|---|
| `cases` | `id, name, purpose, authorization_note, created_at, expires_at` |
| `case_scope` | `case_id, kind, value, authorized` |
| `entities` | `id, case_id, type, value, normalized, first_seen, last_seen` |
| `findings` | `id, case_id, entity_id, run_id, source, kind, data_json, evidence_url, fetched_at, confidence, expires_at` |
| `relations` | `id, case_id, src_id, dst_id, type, finding_id` |
| `runs` | `id, case_id, started_at, finished_at, options_json, status` |
| `source_calls` | `id, run_id, source, host, status, outcome, duration_ms, from_cache, at` |

- Entity types: `domain, host, ip, asn, certificate, organization, email, username, account, url`.
- `(case_id, type, normalized)` is unique. When the same entity appears again, add a finding instead of a new entity row.
- Every relation points to a finding. A relation without evidence cannot be stored.
- Deleting a case deletes everything attached to it (`ON DELETE CASCADE`).
- `source_calls` never stores full URLs, API keys, or response bodies.

### Outcomes

| Outcome | Meaning |
|---|---|
| `found` | A positive signal was seen |
| `not_found` | The source explicitly said it does not exist |
| `blocked` | 403, 429, CAPTCHA, or bot protection |
| `unknown` | A response arrived, but the signals are missing or contradictory |
| `error` | Timeout, DNS failure, or malformed response |
| `skipped` | Missing key, out of scope, or budget exhausted |

### Confidence

Use three levels instead of a numeric score: `confirmed` (an authoritative source such as DNS or RDAP), `likely` (one strong signal), and `weak` (indirect or old data). Each finding states the reason for its level.

## 6. Connector contract

```python
@dataclass(frozen=True)
class ConnectorMeta:
    name: str
    accepts: frozenset[EntityType]
    produces: frozenset[EntityType]
    hosts: frozenset[str]            # the gateway allows only these
    rate: Rate                       # e.g. Rate(4, per_seconds=60)
    api_key_env: str | None
    key_required: bool
    storage: Literal["allowed", "transient"]
    commercial_use: Literal["allowed", "forbidden", "unverified"]
    terms_url: str
    terms_checked_on: date

class Connector(Protocol):
    meta: ConnectorMeta
    def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]: ...
```

A `Result` carries one outcome and zero or more findings. The `Context` gives the connector `http`, `dns`, `clock`, and `logger`.

The username checker is the only component that contacts a large set of hosts. Its allowlist comes from `sites.json`.

### Gateway responsibilities

- Limit rate and concurrency per host. Default: 1 request per second and 2 concurrent connections.
- Honor the `Retry-After` header on `429` and `503` responses. Retry at most twice, then return `blocked`.
- Enforce a 20-second total timeout and a 5 MB response limit. Both can be overridden per source.
- Reject private, local, and cloud-metadata IP ranges. Connect to the IP that was checked, and check every redirect again.
- Send an honest User-Agent: `nos-eye/<version>`. No browser impersonation and no proxy rotation.
- Never write responses from `storage="transient"` sources to disk.

## 7. Sources

### First release, no key needed

| Source | Input to output | Notes |
|---|---|---|
| DNS | domain, host to ip, MX, NS, TXT | Also parse SPF and DMARC |
| [crt.sh](https://crt.sh) | domain to host, certificate | JSON response tested. It can be slow, so allow a long timeout. |
| RDAP (`rdap.org`) | domain, ip to organization, dates | JSON response tested. Do not store personal contact details. |
| [Wayback CDX](https://web.archive.org/cdx/search/cdx) | domain to url, host | JSON response tested. Cap the number of results. |
| [Cert Spotter](https://sslmate.com/ct_search_api/) | domain to host | Fallback for crt.sh. Use without an account is for personal or evaluation purposes and has an hourly limit. |
| [Shodan InternetDB](https://internetdb.shodan.io) | ip to open ports, tags | Free for non-commercial use. Data is updated weekly; we do not scan anything ourselves. |
| [GitHub API](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) | username, organization to account, url | 60 requests per hour without a token, 5,000 with one |
| Public profile APIs (Keybase, Bluesky, Mastodon, DEV, Wikipedia, Hugging Face, Chess.com, Lichess, Codeforces) and npm registry search | username to profile, linked account, proven identity | Documented, keyless endpoints only. Keep only what the owner made public; drop phone numbers, addresses, birth dates, and gender. Rules per source in `docs/sources.md`. |
| Infrastructure (AnubisDB, ip.thc.org, Robtex, mnemonic, urlscan.io search, Microsoft Entra discovery, Tranco, RIPEstat, Tor Onionoo, SANS ISC, GLEIF) | domain to host, passive DNS, tenant, rank; ip to prefix, AS, Tor relay, attack reports; organization to LEI record | Documented, keyless endpoints only. Slow or low-quota sources run in deep scans only. Passive DNS addresses are kept as data and never scanned. Rules per source in `docs/sources.md`. |
| Reputation (Quad9, Cloudflare, and AdGuard filtering resolvers; Spamhaus DBL, ZEN, and DROP; SpamCop) | domain, host, ip to block or listing | Filtered answer compared with the unfiltered twin. Spamhaus refusal codes are `blocked`, never `not_found`. Non-commercial use for the Spamhaus DNS zones. |
| Own DNS lookups (reverse DNS; lookalike domains in deep scans) | ip to host; domain to registered lookalike domain | Through the local resolver only. A PTR name is confirmed only when it resolves back to the address. At most 250 lookalike names a domain; a lookalike is recorded, never scanned. |

### Sources that need a key

| Source | Use | Limits |
|---|---|---|
| [HIBP v3](https://haveibeenpwned.com/API/v3) | Breaches and public pastes that include an email address; stealer log websites for an address on an authorized domain | Needs a subscription key (stealer logs need Pro and a verified domain). Store only the breach's name, title, domain, dates, size, flags, and data types; for a paste only its site, title, date, and size, never its id or link; for stealer logs only website names. |
| [HIBP v3 domain search](https://haveibeenpwned.com/API/v3) | Addresses on an authorized domain that are in breaches or stealer logs, each breach joined with the public catalog; how many customer accounts stealer logs hold for the domain's website | Needs a subscription key (stealer logs need Pro) and a domain verified in the HIBP dashboard. Runs only on a domain marked authorized in the case scope. Store only the part before the @ and the breach or website names; for customer accounts only the count and their email domains. |
| [VirusTotal](https://docs.virustotal.com/reference/public-vs-premium-api) | Domain and IP reputation | Public API: 500 requests per day, 4 per minute. Not allowed in commercial products. |
| Opt-in threat intelligence (AlienVault OTX, AbuseIPDB, GreyNoise, URLhaus, ThreatFox, Google Safe Browsing) | Domain, host, and IP reputation, pulses, abuse reports, malware URLs, indicators of compromise | Free keys, non-commercial use only. Opt-in: a source joins the plan only when its key is set. A lookup discloses the indicator to the service. Rules per source in `docs/sources.md`. |
| [Gravatar](https://docs.gravatar.com/rest/api-data-specifications/) | Email hash to public profile | 1,000 requests per hour with a key |
| urlscan.io with a key | Domain scans under the account's own quota | Optional: urlscan works without a key. |
| Shodan, SecurityTrails, CrowdSec | Domain and IP details | Left out: their terms could not be read on 2026-12-18, and Shodan IP lookups need a paid Membership. |

Active checks. They run only on a domain marked authorized in the case scope; anywhere else they are `skipped` with the reason.

| Source | What it does | Limits |
|---|---|---|
| `subdomain-guess` | Looks up about 150 common host names under the domain (A, then AAAA). A random name is asked first; when the zone answers every name, names that resolve only to those wildcard addresses are dropped. | DNS only, 20 lookups a second. |
| `bucket-guess` | Asks Amazon S3 and Google Cloud Storage, with anonymous requests, whether 21 bucket names built from the domain exist and whether they list their contents, and asks DNS whether 9 Azure storage account names exist. | Keeps at most 10 object names of a public listing; downloads no object. 5 requests a second. |
| `portscan` (deep scans) | Opens a TCP connection to 27 common ports on up to 4 public addresses of the domain or host, then closes it. | Sends nothing and reads nothing. 10 connections a second, 3 seconds each. Private addresses are never probed. |
| `tls-check` | Completes TLS handshakes with the domain on port 443: which of TLS 1.0 to 1.3 it accepts, whether its certificate is trusted and matches the name, and when it expires. | Handshakes only; no HTTP request. Public addresses only. |
| `waf` | Sends one GET request for the domain's home page and names the WAF or CDN in front of it from response headers and cookie names. | No attack-like request to provoke a block. Keeps header names and the product, not the body or cookie values. |
| `nuclei` (deep scans) | Runs the nuclei scanner, if it is installed, with detection templates only: exposures, misconfigurations, technologies, takeovers, TLS, and DNS. | Excludes intrusive, fuzz, dos, bruteforce, default-login, rce, sqli, xss, lfi, and ssrf templates and OAST callbacks; blocks private networks; 10 requests a second. Keeps template id, name, severity, and the matched URL, never the response or extracted values. Skipped when nuclei is not installed. |
| `leakix` (opt-in key) | Asks LeakIX what it has indexed for the domain: exposed services and leak events. | Needs `LEAKIX_API_KEY`. Keeps host, port, protocol, software, plugin, and leak type and severity, never the event summary or credentials. Non-commercial use. |

### Search providers

| Provider | Status |
|---|---|
| Google Custom Search JSON API | **Do not use.** [Closed to new customers](https://developers.google.com/custom-search/v1/overview) and ends on 1 January 2027. |
| [Brave Search API](https://api-dashboard.search.brave.com/documentation/pricing) | 5 USD per 1,000 requests, with 5 USD of free credit each month. Its [terms](https://api-dashboard.search.brave.com/terms-of-service) forbid storing or caching results, so it is `transient`. |
| [Mojeek API](https://www.mojeek.com/services/search/web-search-api/) | The Startup plan allows a one-hour cache; the Business plan includes permanent storage rights. Choose this one if search results must appear in saved reports. |
| SearXNG | Not a default. It queries other search engines behind the scenes, so their terms still apply. |

## 8. Dork engine

Dorks live in YAML files, not in code:

```yaml
- id: public-documents
  title: Public documents
  category: documents
  requires: [domain]
  query: 'site:{domain} (filetype:pdf OR filetype:docx OR filetype:xlsx)'
  scope: any              # any | authorized
  why: Reveals internal documents that were published by mistake.
```

There are two modes:

1. **`links` (default).** The tool generates clickable search links for Google, Bing, and DuckDuckGo. The user opens them in their own browser. This is free and sends no automated queries.
2. **`api`.** The query runs through the chosen provider's official API. An operator the provider does not support is never dropped silently; that dork becomes `skipped`.

The starting set is at least 30 dorks, written in our own words:

| Category | Example | `scope` |
|---|---|---|
| Subdomains | `site:{domain} -site:www.{domain}` | any |
| Documents | `site:{domain} filetype:pdf` | any |
| Mentions of the organization | `"{domain}" -site:{domain}` | any |
| Shared code | `site:github.com "{domain}"` | any |
| Username | `"{username}"` | any |
| Directory listings | `site:{domain} intitle:"index of"` | authorized |
| Configuration and backups | `site:{domain} (ext:env OR ext:bak OR ext:sql)` | authorized |
| Login pages | `site:{domain} inurl:login` | authorized |

`authorized` dorks run only against domains marked as authorized in the case scope, and they must contain `{domain}`. Validate variables before inserting them, and prevent quote and operator injection. Do not copy GHDB in bulk.

## 9. Username engine

### Site entry

```json
{
  "id": "github",
  "name": "GitHub",
  "category": "coding",
  "profile_url": "https://github.com/{username}",
  "probe": { "url": "https://api.github.com/users/{username}", "method": "GET" },
  "username_regex": "^[a-zA-Z0-9](?:[a-zA-Z0-9]|-(?=[a-zA-Z0-9])){0,38}$",
  "found": { "status": [200], "body_any": ["\"login\""] },
  "missing": { "status": [404], "body_any": [] },
  "known_username": "blue",
  "source": { "project": "maigret", "license": "MIT", "commit": "<sha>" },
  "health": { "state": "unverified", "checked_at": null }
}
```

### Decision rule

1. If the username does not match `username_regex`, send no request and return `skipped`.
2. Treat 403, 429, or a known bot-protection page as `blocked`.
3. If only the `found` signal matches, return `found`. If only the `missing` signal matches, return `not_found`.
4. If both or neither match, return `unknown`.

### Building the list

`tools/import_sites.py` converts Sherlock and Maigret data to this schema. Every imported entry starts as `unverified`.

`tools/check_sites.py` tests each site with one known username and one random username. If the first returns `found` and the second returns `not_found`, the entry becomes `verified`. Scans use only `verified` sites by default.

- The first target is 50 verified sites, then 300. Measure accuracy, not the number of sites.
- Do not import all 28,490 Maigret entries. Most are small sites that run the same forum software.
- Skip the 406 Maigret entries with a protection label, and sites that only accept `POST`, in the first import.
- Do not import adult, dating, health, or political categories. Membership of those sites can reveal special categories of personal data under KVKK, the Turkish data protection law.

The same username does not mean the same person. The report lists accounts under "Accounts using this name" and makes no claim about who owns them.

## 10. Engine and correlation

Automatic expansion applies only to infrastructure entities:

| Discovered | Automatic follow-up |
|---|---|
| domain | DNS, crt.sh, RDAP, Wayback, HIBP breach catalog; HIBP domain search if the domain is authorized (a deep scan adds the stealer log searches) |
| host within scope | DNS |
| ip | RDAP, InternetDB |
| email, username, account, organization | None. The user starts a separate scan. |

- Default depth is 2, with at most 500 entities and 1,000 requests. If a limit is reached, the report says so.
- Out-of-scope domains are recorded but not scanned.
- A failing source does not stop the scan.
- Findings collected before `Ctrl+C` are kept.

Correlation rules are explicit, testable functions. The first rules are: hosts sharing an IP, names on the same certificate, domains using the same name server, and hosts that appear only in old records. IPs that belong to CDNs or shared hosting do not count as evidence of a relation.

## 11. Usage

```
nos-eye case create "My own domain" --purpose self-audit --expires 90d
nos-eye scope add <case> domain example.com --authorized
nos-eye scan domain example.com --case <case>
nos-eye scan username sample --case <case>
nos-eye scan email me@example.com --case <case>
nos-eye dorks domain example.com --case <case> --mode links
nos-eye report <case> --format html --out report.html
nos-eye case delete <case>
nos-eye purge --expired
nos-eye sources                 # status, keys, limits
```

Exit codes: `0` success, `1` error, `2` incorrect usage, `3` partial result.

## 12. Security and data protection

- API keys are read from environment variables. They are never written to logs, the database, or reports. The repo contains only `.env.example`.
- All external text is untrusted. Escape it in HTML reports, make only `http` and `https` links clickable, and neutralize CSV cells that start with `=`, `+`, `-`, or `@`.
- Strip control characters from terminal output.
- The web UI listens only on `127.0.0.1`, validates the `Host` header, and uses CSRF protection.
- Every case needs a purpose. The default retention period is 90 days.
- `purge` deletes expired cases. The tool reports expired cases each time it starts.

KVKK also covers personal data that is publicly available. If the tool is used on other people's data, assess the legal basis, notice, and data security obligations separately. Consult a technology lawyer before publishing the tool or selling it.

## 13. Phases

Each phase gets its own branch and its own PR. Do not start a phase until the previous one meets its acceptance criteria.

### Phase 0: Skeleton
- `pyproject.toml`, `src` layout, ruff, mypy, pytest, `.gitignore`, `.env.example`, README.
- `tools/check_language.py`, which fails if a tracked text file contains Turkish-specific letters.
- GitHub Actions: lint, type check, language check, and tests on Windows and Linux.

**Acceptance:** `pip install -e ".[dev]"` works in a clean virtual environment. `nos-eye --version` prints the version. All checks pass. The language check fails on a test file that contains a Turkish letter.

### Phase 1: Model and store
- Models, normalization (IDN, letter case, trailing dot, IPv6), SQLite, and migrations.
- The `case` and `scope` commands, and `purge`.

**Acceptance:** Different spellings of the same entity become one record. Deleting a case leaves no rows in any table. A test migrates an empty database to the latest schema.

### Phase 2: Network gateway
- Rate limits, retries, size limit, SSRF protection, and audit log. There is no response cache: raw responses about a target would outlive the case that asked for them, and a rescan would see old answers. The `from_cache` column stays and is always 0.

**Acceptance:** Tests prove that `127.0.0.1`, `169.254.169.254`, `::1`, and redirects to private addresses are rejected; `Retry-After` is honored; API keys do not appear in logs; and `transient` responses are not written to disk.

### Phase 3: Domain scan (first usable release)
- DNS, crt.sh, RDAP, Wayback, Cert Spotter, and InternetDB.
- Engine, depth and budget limits, JSON report, and terminal table.

**Acceptance:** `nos-eye scan domain example.com` returns real results, and every finding has a source and a time. When crt.sh is down, the scan still completes, the exit code is `3`, and the report shows crt.sh as `error`.

### Phase 4: Username engine
- Site schema, decision rule, import and verification tools, license file, and GitHub connector.

**Acceptance:** At least 50 sites are `verified`. Five randomly generated usernames produce no `found` result on those sites. A blocked site is never reported as `not_found`.

### Phase 5: Dork engine
- Schema, at least 30 dorks, `links` mode, and the Brave and Mojeek providers.

**Acceptance:** `links` mode sends no network requests. An `authorized` dork does not run against an unauthorized domain. Brave results are absent from the database and from `--out` files, which get only result counts. Injection tests pass.

### Phase 6: Email
- Syntax, MX, SPF, DMARC, Gravatar, and HIBP: breaches, pastes, and, for an address on an authorized domain, stealer log websites.

**Acceptance:** No request goes to any site's login, sign-up, or password-reset address. Without an HIBP key, the result is `skipped` and the reason is shown.

### Phase 7: Correlation and reports
- Correlation rules, HTML and CSV reports, and a relation graph.
- Report sections: summary, findings, relations, sources that could not be checked, and method.

**Acceptance:** The HTML report is a single file that opens without internet access. Fake data containing `<script>` does not execute. Sources that could not be checked are visible.

### Phase 8: Web UI
- Case list, starting a scan, live progress, findings table with filters, graph, and report download.

**Acceptance:** A case created in the CLI shows the same data in the web UI. The UI cannot be reached from another machine. It is usable with a keyboard.

### Later
Shodan and urlscan.io, scheduled rescans with change reports, 300 verified sites, and a package release. Start these only if the project owner asks.

## 14. Testing

- Unit tests do not touch the network. Use `respx` and recorded responses; a test fails if it opens a real connection.
- Each connector has at least five tests: normal response, empty response, 429, malformed content, and timeout.
- Recorded responses contain no real personal data. Use `example.com` and invented names.
- Run live tests manually with `pytest -m live`. They do not run in CI.

## 15. Decisions

**Made:**

- The project is personal, not commercial. If that changes, InternetDB and the free VirusTotal API must be removed, and Cert Spotter needs an account.
- The project is English only.
- Breach exposure checks are in scope for early defense (owner's decision, 2026-12-18). They use only HIBP's official API, keep no credentials, and check a whole domain only when it is marked authorized. Raw leaked data stays out of scope, and so do unofficial lookup services such as Hudson Rock's keyless endpoint.

**Pending:**

| Decision | Current default | What it changes |
|---|---|---|
| Repo license | None chosen, not published | MIT or Apache 2.0 would suit an open-source release |
| Pay for a search API? | No, `links` mode only | Storing results requires Mojeek Business |
| HIBP subscription | None | The email checks (`hibp`, `hibp-pastes`, `hibp-stealer-email`) and the domain searches (`hibp-domain`, `hibp-stealer`, `hibp-stealer-customers`) stay `skipped`; the breach catalog (`hibp-catalog`) needs no key |
