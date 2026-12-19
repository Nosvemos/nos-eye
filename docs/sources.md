# Sources

The rules for each source that nos-eye queries, taken from the source's own pages. Each connector copies these values into its `ConnectorMeta`. When the operator's own pages were checked and state no rule, it is marked `not stated`, with the pages that were read. That is not a guess in either direction, and the connector uses the stricter setting: `transient` storage, and no claim that commercial use is allowed. Every source was checked; none is left `unverified`.

`storage` records whether the terms allow keeping raw responses. nos-eye keeps none on disk for any source: there is no response cache, so nothing a source returned outlives the case that asked for it, and every scan asks again. Findings are stored in the case database. Dork results from a search API whose terms forbid keeping them are never stored, not even in an `--out` file.

Rules were first checked on 2026-12-17. Every rule marked `not stated` or changed below was checked again on 2026-12-18.

## Summary

| Source | Connector | Rate used by nos-eye | Storage | Commercial use |
|---|---|---|---|---|
| DNS | `dns` | Local resolver, no HTTP | not applicable | allowed |
| crt.sh | `crtsh` | 5 requests per minute | transient (not stated) | not stated |
| RDAP via rdap.org | `rdap` | 1 request per second per host | transient (not stated) | not stated |
| Wayback CDX | `wayback` | 15 requests per minute | transient (no personal data) | forbidden (research only) |
| Cert Spotter | `certspotter` | 10 requests per hour | transient (not stated) | forbidden without an account |
| Shodan InternetDB | `internetdb` | 1 request per second | transient (not stated) | forbidden |
| GitHub REST API | `github` | 1 request per second | allowed | allowed |
| Team Cymru IP to ASN (DNS) | `asn` | 10 queries per second, through the local resolver | transient | not stated |
| Reverse DNS (PTR) | `ptr` | 10 queries per second, through the local resolver | transient | allowed (no third-party terms) |
| Lookalike domains (DNS) | `lookalike` (deep) | 20 queries per second, through the local resolver, at most 250 names a domain | transient | allowed (no third-party terms) |
| Extra DNS records | `dnsextra` (deep) | Local resolver, no HTTP | not applicable | allowed |
| Common Crawl index | `commoncrawl` (deep) | 1 request per 2 seconds | transient (not stated) | not stated |
| GitLab.com users API | `gitlab` | 1 request per minute | transient (no bulk collection) | allowed |
| Hacker News API | `hackernews` | 2 requests per second | transient (not stated) | not stated |
| Username sites | `site:<id>` | 1 request per second per site | transient | treated as forbidden |
| Email DNS | `email_dns` | Local resolver, no HTTP | not applicable | allowed |
| Gravatar | `gravatar` | 1 request per 4 seconds | transient (allowed with refresh) | allowed |
| keys.openpgp.org | `openpgp` | 1 request per minute | transient (not stated) | not stated |
| Have I Been Pwned | `hibp` | 10 requests per minute | allowed (breach catalog fields only) | allowed with a subscription; CC BY 4.0 attribution |
| HIBP pastes | `hibp-pastes` | 10 requests per minute | allowed (paste site, title, date, size; no id or link) | allowed with a subscription; CC BY 4.0 attribution |
| HIBP stealer logs by address | `hibp-stealer-email` (addresses on authorized domains) | 10 requests per minute | allowed (website names only) | allowed with a Pro subscription; CC BY 4.0 attribution |
| HIBP breach catalog | `hibp-catalog` | 10 requests per minute (no documented limit) | allowed (catalog fields only) | allowed; CC BY 4.0 attribution |
| HIBP domain search | `hibp-domain` (authorized domains) | 2 requests per 2 minutes (search and catalog) | allowed (alias and breach names, catalog fields) | allowed with a subscription; CC BY 4.0 attribution |
| HIBP stealer logs | `hibp-stealer` (deep, authorized domains) | 1 request per minute (actual limit unverified) | allowed (alias and website names only) | allowed with a Pro subscription; CC BY 4.0 attribution |
| HIBP stealer logs by website | `hibp-stealer-customers` (deep, authorized domains) | 1 request per minute (actual limit unverified) | allowed (count and email domains only) | allowed with a Pro subscription; CC BY 4.0 attribution |
| Keybase | `keybase` | 1 request per 2 seconds | transient (not stated) | not stated |
| Bluesky AppView | `bluesky` | 1 request per second | transient (not stated) | not stated |
| Mastodon (mastodon.social) | `mastodon` | 1 request per second | transient (not stated) | not stated |
| DEV (Forem API) | `devto` | 1 request per second | transient (not stated) | not stated |
| Wikipedia (MediaWiki API) | `wikipedia` | 1 request per 6 seconds | allowed | allowed |
| Hugging Face | `huggingface` | 1 request per second | transient (not stated) | not stated |
| Chess.com PubAPI | `chesscom` | 1 request per second | transient (not stated) | not stated |
| Lichess | `lichess` | 1 request per second | transient (not stated) | allowed |
| Codeforces | `codeforces` | 1 request per 2 seconds | transient (not stated) | not stated |
| npm registry search | `npm` | 1 request per second | transient (not stated) | allowed |
| RubyGems.org owner API | `rubygems` | 2 requests per second | transient (not stated) | not stated |
| Codeberg (Forgejo API) | `codeberg` | 1 request per second | transient (not stated) | not stated |
| AnubisDB | `anubis` | 1 request per second | transient (not stated) | not stated |
| ip.thc.org | `thc` | 1 request per 2 seconds | transient (not stated) | not stated |
| Robtex free API | `robtex` (deep) | 10 requests per hour | transient (not stated) | not stated |
| mnemonic passive DNS | `mnemonic` (deep) | 1 request per 6 seconds | transient (not stated) | not stated |
| urlscan.io search | `urlscan` (deep) | 1 request per 2 seconds | transient (not stated) | forbidden (personal, non-commercial use) |
| Microsoft Entra discovery | `entra` | 1 request per second | transient (not stated) | not stated |
| Tranco list | `tranco` | 1 request per second | transient (not stated) | not stated |
| RIPEstat Data API | `ripestat` | 4 requests per second | transient (no redistribution) | forbidden without written permission |
| Tor Onionoo | `tor` | 1 request per second | transient (not stated) | not stated |
| SANS ISC (DShield) | `isc` (deep) | 1 request per 2 seconds | transient (CC BY-NC-SA 4.0) | forbidden (non-commercial licence) |
| GLEIF API | `gleif` (organizations) | 1 request per second | allowed (CC0) | allowed (CC0) |
| Filtering resolvers | `dnsfilter` | 6 queries per second, to six public resolvers | not applicable | not stated |
| Spamhaus DBL (DNS) | `spamhaus-dbl` | 5 queries per second, through the local resolver | transient | forbidden (free for non-commercial use) |
| Spamhaus ZEN (DNS) | `spamhaus-zen` | 5 queries per second, through the local resolver | transient | forbidden (free for non-commercial use) |
| Spamhaus DROP | `spamhaus-drop` (deep) | each file at most once an hour per process | transient (kept in memory only) | allowed ("free for any use") |
| SpamCop Blocking List (DNS) | `spamcop` | 5 queries per second, through the local resolver | transient | not stated |
| VirusTotal API v3 | `virustotal` (opt-in) | 1 request per 15 seconds | transient (not stated) | forbidden (public API) |
| AlienVault OTX | `otx` (opt-in) | 2 requests per second | transient (not stated) | forbidden (non-commercial use) |
| AbuseIPDB API v2 | `abuseipdb` (opt-in) | 1 request per second | transient (no resale) | forbidden (free plan) |
| GreyNoise Community API | `greynoise` (opt-in, deep) | 1 request per 2 seconds | transient (not stated) | forbidden (free account) |
| abuse.ch URLhaus | `urlhaus` (opt-in) | 1 request per second | transient (not stated) | forbidden (fair use; commercial use needs a subscription) |
| abuse.ch ThreatFox | `threatfox` (opt-in) | 1 request per second | transient (not stated) | forbidden (fair use; commercial use needs a subscription) |
| Google Safe Browsing v4 | `safebrowsing` (opt-in) | 1 request per second | transient (only while the answer's cache time lasts) | forbidden (non-commercial use) |
| Active: subdomain guessing | `subdomain-guess` (authorized domains) | 20 DNS lookups per second | allowed (own DNS answers) | allowed (no third-party terms) |
| Active: bucket-name guessing | `bucket-guess` (authorized domains) | 5 requests per second | allowed (bucket existence only) | allowed (anonymous requests to public endpoints) |
| Active: TCP connect check | `portscan` (authorized, deep) | 10 connections per second | allowed (own hosts) | allowed (no third-party terms) |
| Vulnerability: TLS check | `tls-check` (authorized) | 5 handshakes per second | allowed (own hosts) | allowed (no third-party terms) |
| Vulnerability: WAF detection | `waf` (authorized) | 1 request per second | allowed (header names and products only) | allowed (no third-party terms) |
| Vulnerability: nuclei detection scan | `nuclei` (authorized, deep; needs nuclei installed) | 10 requests per second inside nuclei | allowed (template matches only) | allowed (nuclei is MIT; templates are MIT) |
| LeakIX API | `leakix` (opt-in, authorized) | 1 request per second | transient (no redistribution) | forbidden (no commercial use without a written agreement) |
| Brave Search API | `brave` (dorks) | 1 request per second | forbidden, never stored | allowed under the API terms |
| Mojeek Search API | `mojeek` (dorks) | 1 request per second | only with storage rights (`--save`) | allowed under the API terms |

## DNS

- Queries go to the resolver configured on the machine, through dnspython. No third-party service is involved.
- Records: A and AAAA for every name in scope. MX, NS, TXT, and `_dmarc` TXT for domains only.
- No terms apply. The DNS row in the audit log uses the queried name as its host.
- Every query counts toward the scan's request limit (`--max-requests`) and goes through the same per-source rate limiter as HTTP calls, so a deep scan cannot flood the local resolver.

## crt.sh

- Operator: Sectigo.
- Endpoint: `GET https://crt.sh/?q=%.<domain>&output=json&deduplicate=Y`. The `%.` prefix matches every name below the domain.
- Response: a JSON array. Each object has `id`, `issuer_name`, `common_name`, `name_value` (names separated by newlines), `serial_number`, `not_before`, `not_after`, and `entry_timestamp`. The JSON output has no SHA-256 fingerprint, so crt.sh results do not create `certificate` entities. They are stored as findings with the crt.sh ID.
- `name_value` can contain email addresses from S/MIME certificates. The connector drops every value that is not a host name.
- Rate limit: the maintainer stated "The current per-IP address rate limit is 5 requests per minute" in the crt.sh group in June 2023 ([source](https://groups.google.com/g/crtsh/c/QXQFoy331pE)). The same post says HTTP 502 responses are common. No newer limit is published.
- Terms: no terms page exists on crt.sh. In 2017 the operator wrote that the aim is to make the data "freely available to everyone" and that abusive users may be blocked ([source](https://groups.google.com/g/certificate-transparency/c/6IJ8eVBr9ro)).
- Storage and commercial use: not stated. crt.sh has no terms page; the home page was read on 2026-12-17 and answered 502 on 2026-12-18. The 2017 statement above is the only published guidance.
- Timeout: 60 seconds, because responses are often slow.

## RDAP via rdap.org

- Endpoint: `GET https://rdap.org/domain/<name>` and `GET https://rdap.org/ip/<address>` ([source](https://about.rdap.org/)). rdap.org answers 302 with the authoritative registry's URL, and the gateway follows it.
- Redirect targets: the gateway only follows a redirect to a host listed in the IANA bootstrap files ([RFC 9224](https://www.rfc-editor.org/rfc/rfc9224)): `https://data.iana.org/rdap/dns.json`, `ipv4.json`, and `ipv6.json`. The connector downloads the file it needs once per scan.
- Status codes on rdap.org: 404 means rdap.org knows no authoritative server, which nos-eye reports as `unknown`. A 404 from the registry itself is `not_found`. 429 is a temporary rate limit.
- Rate limit: "Cloudflare limits clients to a maximum of 10 requests in 10 seconds" ([source](https://about.rdap.org/)). nos-eye sends at most 1 request per second to each host. Each registry sets its own limit; the gateway's per-host limit covers them, and a 429 from any of them is `blocked`.
- Terms: rdap.org publishes no terms of use; its page says only that individual queries are not logged and that higher limits are available to supporters ([source](https://about.rdap.org/), checked 2026-12-18). Registry terms differ per registry and are shown in each RDAP response's `notices`.
- Storage and commercial use: not stated.
- Personal data: only the registrar of a domain and the organization of an IP network are kept. Contact entities (registrant, administrative, technical, abuse) are never stored. For an IP network, the holder's name is kept only when its vCard says `kind: org`.

## Wayback CDX

- Endpoint: `GET https://web.archive.org/cdx/search/cdx?url=<domain>&matchType=domain&output=json&fl=original,timestamp,statuscode,mimetype&collapse=urlkey&limit=100` ([documentation](https://github.com/internetarchive/wayback/blob/master/wayback-cdx-server/README.md)).
- Response: a JSON array whose first row holds the field names. An empty array means no captures.
- Results are capped at 100 unique URLs per domain.
- Rate limit: no number is published. The Internet Archive asks automated tools to "Honor `429 Too Many Requests` responses and `Retry-After` headers" ([source](https://archive.org/developers/bots.html)). nos-eye's own limit of 15 requests per minute is a choice, not a published rule.
- Terms: the [terms of use](https://archive.org/about/terms) (dated 31 December 2014, read on 2026-12-18) grant access to the collections "for scholarship and research purposes only" and ask users not to collect or store personal data about anyone.
- Commercial use: `forbidden`. Storage: nos-eye keeps only archived URLs, capture times, status codes, and MIME types, and no page content (`transient`).

## Cert Spotter (SSLMate)

- Endpoint: `GET https://api.certspotter.com/v1/issuances?domain=<domain>&include_subdomains=true&expand=dns_names&expand=issuer` ([documentation](https://sslmate.com/help/reference/ct_search_api_v1)). Only the first page is read.
- Response: a JSON array of issuances with `id`, `tbs_sha256`, `cert_sha256`, `dns_names`, `not_before`, `not_after`, `revoked`, and `issuer.friendly_name`. `cert_sha256` is used as the `certificate` entity.
- Rate limit: the free plan allows "10 full-domain queries / hour" ([source](https://sslmate.com/ct_search_api/)). nos-eye uses Cert Spotter only as a fallback when crt.sh fails, so one scan normally makes zero or one request.
- Terms: without an account, queries are allowed "for personal or evaluation purposes" ([source](https://sslmate.com/ct_search_api/)). That is recorded as `commercial_use = forbidden`.
- Storage: not stated on the API page or in the [terms](https://sslmate.com/terms) (checked 2026-12-18), so it is `transient`.

## Shodan InternetDB

- Endpoint: `GET https://internetdb.shodan.io/<ip>` ([source](https://internetdb.shodan.io/)). No key is needed.
- Response: `ip`, `ports`, `cpes`, `hostnames`, `tags`, and `vulns`. A 404 means Shodan has no data for the address.
- Data is updated once a week. nos-eye only reads it and does not scan anything itself.
- Rate limit: bursts of up to 10,000 requests per second are allowed ([source](https://book.shodan.io/developer-apis/internetdb/)). nos-eye sends at most 1 request per second.
- Commercial use: `forbidden`. "It's free for non-commercial use", and making money with it needs an enterprise license ([source](https://internetdb.shodan.io/)).
- Attribution: Shodan's [terms of service](https://static.shodan.io/legal/terms.html), section 6.7, require attributing included data to Shodan. Reports name the source of every finding.
- Storage: not stated on the InternetDB page or in the terms (checked 2026-12-18), so it is `transient`.

## GitHub REST API

- Endpoints: `GET https://api.github.com/users/<login>` ([documentation](https://docs.github.com/en/rest/users/users#get-a-user)) and `GET https://api.github.com/users/<login>/social_accounts` ([documentation](https://docs.github.com/en/rest/users/social-accounts#list-social-accounts-for-a-user)), both with `Accept: application/vnd.github+json` and `X-GitHub-Api-Version: 2026-03-10` (checked 2026-12-18: its breaking changes touch `/rate_limit`, team creation, and repository settings, not this endpoint; [changelog](https://github.blog/changelog/2026-03-10-rest-api-version-2026-03-10-is-now-available)).
- Key: optional, `GITHUB_TOKEN`. Without it the limit is 60 requests per hour per IP address; with a token it is 5,000 per hour ([source](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)). When the limit is used up, GitHub answers 403 or 429 with `x-ratelimit-remaining: 0`, and nos-eye reports `blocked` with a hint to set the token.
- A 404 is `not_found`. A login that GitHub could not accept (see the [username rules](https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication)) is `skipped` without a request.
- The `github_account` finding keeps `login`, `id`, `type`, `html_url`, `created_at`, `updated_at`, and `public_repos`. The `profile` finding keeps what the owner chose to make public: display name, bio, company, location, website, public email, avatar, follower counts, and the social accounts the profile lists. GitHub does not check those links, so each one is a lead with weak confidence. A failed social accounts call ends the run with its own outcome; the account finding is kept.
- Terms: the [GitHub Terms of Service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service), section H, allow API use within the rate limits. Storage: `allowed`. Commercial use: `allowed`. Checked on 2026-12-18.

## Team Cymru IP to ASN mapping

- Operator: Team Cymru. Free service, queried over DNS as the operator recommends for single lookups ([source](https://www.team-cymru.com/ip-asn-mapping)).
- Queries: TXT `<reversed IPv4 octets>.origin.asn.cymru.com` (or the reversed IPv6 nibbles under `origin6.asn.cymru.com`) returns `ASN | prefix | country | registry | allocated`. TXT `AS<n>.asn.cymru.com` returns the AS name.
- Only public addresses are looked up. Private, loopback, and other reserved addresses end as `skipped`.
- Rate limit: none published for the DNS interface. The page recommends DNS for individual lookups and says that hosts which hammer the whois server are null routed. nos-eye sends at most 10 queries per second, through the local resolver, which caches answers.
- Storage and commercial use: not stated. The page calls the service free and links no terms of use (checked 2026-12-18). Findings keep only the mapping itself.
- The page warns that country codes are registry data, not locations. Findings keep the code as the registry recorded it and never present it as where an address is.
- The audit log uses `asn.cymru.com` as the host.

## Extra DNS records (deep scans)

- Same resolver as the DNS connector; no third-party service is involved.
- Domain: CAA, SOA (the responsible-person mailbox is dropped), DS (DNSSEC), `_mta-sts` TXT, `_smtp._tls` TXT (TLS-RPT; `mailto:` addresses are reduced to their domain), `default._bimi` TXT, DKIM TXT for 8 common selectors, and SRV for 8 common services.
- Host: CNAME.
- These names are standard records that any resolver answers. Guessing DKIM selectors is not brute force: the list is fixed and short.

## Reverse DNS (PTR)

- Same resolver as the DNS connector; no third-party service is involved.
- Query: PTR for the address's `in-addr.arpa` or `ip6.arpa` name. `NXDOMAIN` or an empty answer is `not_found`. Private and reserved addresses are `skipped`.
- Each PTR name (at most 10) is looked up forward (A for IPv4, AAAA for IPv6). A name that resolves back to the address is forward-confirmed and `confirmed`; anyone who controls an address's reverse zone can write any name into a PTR record, so an unconfirmed name is `weak`. A failed forward lookup keeps the name as `weak` and adds an `error`.
- The audit log uses the reverse name (for example `34.216.184.93.in-addr.arpa`) as the host.

## Lookalike domains (deep scans)

- Same resolver as the DNS connector. Nothing is sent to the domain's own name servers or to any web server.
- nos-eye builds the names itself from the first label of the domain: another top-level domain (only for names with two labels), a character left out, two neighbours swapped, an ASCII lookalike (`o`/`0`, `l`/`1`, `rn`/`m`, `vv`/`w`, `cl`/`d`, and others), a character doubled, a hyphen added, a vowel changed, and a neighbouring QWERTY key. Names already in IDNA form (`xn--`) are `skipped`. At most 250 names are checked, the more likely techniques first; the result says how many were left out.
- A name is registered when its NS lookup returns name servers. `NXDOMAIN` or an answer without NS records is not a registration, so wildcard answers do not count. For a registered name, nos-eye also keeps its A and MX records.
- A failed NS lookup is an `error` with the count of failed names, never `not_found`; what was found is still reported.
- A registered lookalike may belong to the brand owner or be unrelated. The finding says only that it is registered. Lookalike domains are recorded, never scanned, because they are outside the case scope.

## Common Crawl index (deep scans)

- Operator: Common Crawl Foundation. Endpoints: `GET https://index.commoncrawl.org/collinfo.json` for the newest collection, then that collection's CDX API with `matchType=domain&output=json&limit=300`.
- A 404 that says "No Captures found" means `not_found`; any other 404 is an `error`.
- Terms of use: the data may not be used to invade privacy or for illegal purposes ([source](https://commoncrawl.org/terms-of-use)). nos-eye stores only URLs (without query strings), capture times, HTTP status, and MIME type.
- Rate limit: no number is published. The [FAQ](https://commoncrawl.org/faq) says the CDX endpoint is heavily rate limited, asks clients to sleep between calls, and says a blocked IP should wait 24 hours. nos-eye sends 1 request per 2 seconds with a 60-second timeout, and reports a 429 or 503 as `blocked`.
- Storage and commercial use: not stated. The terms (last updated 7 March 2024) forbid collecting personal information for use apart from the crawled content and recommend legal advice before any use, including commercial use (checked 2026-12-18).

## GitLab.com users API

- Endpoint: `GET https://gitlab.com/api/v4/users?username=<name>` without a token ([source](https://docs.gitlab.com/api/users/)). An empty list means `not_found`.
- Kept: username, profile URL, numeric ID, and state. The display name and avatar are not stored.
- Rate limit: [GitLab.com rate limits](https://docs.gitlab.com/user/gitlab_com/rate_limits/) allow unauthenticated traffic from one IP address 500 requests a minute and 60 an hour, whichever is lower. nos-eye sends 1 request per minute, which stays under 60 an hour.
- Terms: the [GitLab API Terms of Use](https://handbook.gitlab.com/handbook/legal/api-terms/) (modified 2026-08-27) allow building and distributing an integration, forbid exceeding rate limits, and forbid bulk collection or scraping of API data. They do not restrict commercial use. Commercial use: `allowed`. nos-eye looks up one name per scan. Checked on 2026-12-18.

## Hacker News API

- Operator: Y Combinator, through Firebase. Endpoint: `GET https://hacker-news.firebaseio.com/v0/user/<id>.json`. `null` means `not_found` ([source](https://github.com/HackerNews/API)).
- The documentation says "There is currently no rate limit". nos-eye still limits itself to 2 requests per second.
- Kept: ID, profile URL, creation date, and karma. The free-text `about` field is not stored.
- Storage and commercial use: not stated. The README publishes no data terms; the MIT license covers the repository (checked 2026-12-18).

## npm registry search

- Operator: npm, Inc. (GitHub). Endpoint: `GET https://registry.npmjs.org/-/v1/search?text=maintainer:<name>&size=100` ([documentation](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md)). No key.
- Only packages whose `maintainers` list holds exactly this user name are kept, because search results can be fuzzy. An empty list is `not_found`; a user with no packages looks the same, and the message says "no packages".
- Kept: package name, version, date, and page URL, and the user's profile URL. Maintainer and publisher email addresses are in the answer and are never stored. Names that npm does not allow (npm user names are lower case) are `skipped` without a request.
- Rate limit: not published for the registry API. The [crawler policy](https://docs.npmjs.com/policies/crawlers) asks website crawlers for at most 1 request per second; nos-eye uses that rate for the registry too.
- Terms: the [npm Open-Source Terms](https://docs.npmjs.com/policies/open-source-terms) (updated 2022-03-10) say "You are free to use npm Open Source for commercial projects". Commercial use: `allowed`. Storage: not stated. Checked on 2026-12-19.

## RubyGems.org owner API

- Operator: Ruby Central. Endpoint: `GET https://rubygems.org/api/v1/owners/<handle>/gems.json` ([documentation](https://guides.rubygems.org/rubygems-org-api/#owner-methods)). No key.
- Missing: an unknown handle answers `404` with the text "Owner could not be found." (seen on 2026-12-19 with an invented handle; the status is not documented). An account that owns no gem answers `[]`. Both are `not_found`, with different messages.
- Kept: gem name, version, version date, download count, and page URL, up to 100 gems with the total, and the profile URL. Author names, gem metadata, and checksums are not kept. The separate profile endpoint, which can return an email address, is not called.
- Rate limit: "API and website: 10 requests per second" ([source](https://guides.rubygems.org/rubygems-org-rate-limits/)). nos-eye sends at most 2 per second.
- Terms: the [Acceptable Use Policy](https://rubygems.org/policies/acceptable-use) forbids "excessive automated bulk activity" and placing undue burden on the servers through automated means; one request per username scan is far below that. The [terms of service](https://rubygems.org/policies/terms-of-service) say nothing about storage or commercial use of API answers. Storage and commercial use: not stated. Checked on 2026-12-19.

## Public profile APIs

These connectors run on every username scan target, and in deep scans on usernames another profile has proven (a Keybase proof, a Mastodon link with a verification date). Each one keeps the profile fields in PLAN.md section 6 (id, name, display name, bio, avatar, website, location, follower counts, creation date) and the links the profile lists. Phone-number-like text is removed from free text before it is stored. A link the platform has verified is `confirmed`; any other link is a lead with `weak` confidence. Nothing here is stored outside the case database. All were checked on 2026-12-18; endpoints were read from the official documentation, and no profile was fetched while checking.

Docker Hub was considered and left out: `/v2/users/<name>/` is not in the [official API reference](https://docs.docker.com/reference/api/hub/latest/), and the [Docker terms](https://www.docker.com/legal/docker-terms-service/) allow automated access only through documented APIs.

### Keybase

- Endpoint: `GET https://keybase.io/_/api/1.0/user/lookup.json?usernames=<name>&fields=basics,profile,proofs_summary` ([documentation](https://keybase.io/docs/api/1.0/call/user/lookup)). No key.
- Missing: the documentation says the `them` array holds `null` for a user that was not found (HTTP 200); an older `status.name` of `NOT_FOUND` is also read as missing.
- Kept: id, username, full name, bio, location, creation time, and each proof whose `state` is 1. Proofs are `verified` links. A proof's name on another service becomes a proven username; a `dns` or `generic_web_site` proof becomes a proven domain. The `proofs_summary` field names are not on the user objects page and are `unverified`.
- Rate limit: not documented. nos-eye sends one request every 2 seconds.
- Terms: [Keybase terms](https://keybase.io/docs/terms) forbid access by "methods we don't provide"; the API is one they provide. Storage and commercial use: not stated.

### Bluesky AppView

- Endpoint: `GET https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=<handle>` ([lexicon](https://github.com/bluesky-social/bsky/blob/main/lexicons/app/bsky/actor/getProfile.json)). A name without a dot is looked up as `<name>.bsky.social`. No key: the public AppView does not take authentication.
- Missing: HTTP 400 with "Profile not found" in the message. The lexicon declares no errors, so this shape is `unverified`.
- A handle on a domain other than `bsky.social` is a proven domain: Bluesky verifies the domain before it allows the handle.
- Rate limit: "generous", with no number ([source](https://docs.bsky.app/docs/advanced-guides/rate-limits)). nos-eye sends one request per second.
- Terms: the [developer guidelines](https://docs.bsky.app/docs/support/developer-guidelines) ask services to delete content a user has deleted; nos-eye stores no posts. Storage and commercial use: not stated.

### Mastodon (mastodon.social)

- Endpoint: `GET https://mastodon.social/api/v1/accounts/lookup?acct=<name>` ([documentation](https://docs.joinmastodon.org/methods/accounts/#lookup)). The documentation now lists a user token for this method; anonymous use is `unverified`. A 401 or 403 is reported as `blocked`, never `not_found`.
- Missing: HTTP 404 with `{"error":"Record not found"}`.
- Profile fields with a `verified_at` date are `verified` links (rel="me"), and a verified link to a known service gives a proven username. Other fields are leads.
- Rate limit: 300 requests per 5 minutes per IP ([source](https://docs.joinmastodon.org/api/rate-limits/)). nos-eye sends one request per second.
- Terms: the [mastodon.social terms](https://mastodon.social/terms) have no automated-access clause. Storage and commercial use: not stated.

### DEV (Forem API)

- Endpoint: `GET https://dev.to/api/users/by_username?url=<name>`. The [Forem v1 specification](https://developers.forem.com/api/v1) says the id may be the username, but the [Forem controller](https://github.com/forem/forem/blob/main/app/controllers/concerns/api/users_controller.rb) (read on 2026-12-20) looks a name up only through the literal `by_username` with the name in `url`; any other value is read as a numeric id. No key.
- Missing: only 200 is documented; a 404 is read as missing (`unverified`).
- The GitHub and Twitter usernames on the profile are leads.
- Rate limit: none documented for this endpoint. nos-eye sends one request per second.
- Terms: the [DEV terms](https://dev.to/terms) have no automated-access clause. Storage and commercial use: not stated.

### Wikipedia (MediaWiki Action API)

- Endpoint: `GET https://en.wikipedia.org/w/api.php?action=query&list=users&ususers=<name>&usprop=editcount|registration|groups&format=json&formatversion=2` ([documentation](https://www.mediawiki.org/wiki/API:Users)). No key.
- Missing: HTTP 200 with `missing` or `invalid` on the user entry.
- Kept: user id, name, edit count, registration date, and groups. Gender and block details are never requested.
- Rate limit: 10 requests per minute for requests identified only by IP, 200 per minute with a compliant User-Agent ([source](https://www.mediawiki.org/wiki/Wikimedia_APIs/Rate_limits)). nos-eye sends one request every 6 seconds, within the lower limit.
- Terms: the [Wikimedia Terms of Use](https://foundation.wikimedia.org/wiki/Policy:Terms_of_Use) allow reuse. Storage: `allowed`. Commercial use: `allowed`.

### Hugging Face

- Endpoint: `GET https://huggingface.co/api/users/<name>/overview`, in the official [OpenAPI file](https://huggingface.co/.well-known/openapi.json). No key.
- Missing: only 200 is documented; a 404 is read as missing (`unverified`).
- Rate limit: 500 API calls per 5 minutes per IP for anonymous use ([source](https://huggingface.co/docs/hub/rate-limits)). nos-eye sends one request per second.
- Terms: the [terms of service](https://huggingface.co/terms-of-service) have no automated-access clause. Storage and commercial use: not stated.

### Chess.com PubAPI

- Endpoint: `GET https://api.chess.com/pub/player/<lowercase name>` ([documentation](https://www.chess.com/news/view/published-data-api)). No key.
- Missing: HTTP 404, documented.
- Rate limit: serial access is unlimited, parallel requests may get 429. nos-eye sends one request per second.
- Terms: the brand rules on the same page apply to piece designs and colors. Storage and commercial use: not stated.

### Lichess

- Endpoint: `GET https://lichess.org/api/user/<name>` ([documentation](https://lichess.org/api#tag/Users/operation/apiUser)). No key.
- Missing: only 200 is documented; a 404, or an account marked `disabled` or `closed`, is read as missing.
- The links in the profile's link field are leads.
- Rate limit: "Only make one request at a time"; after a 429, wait a minute. nos-eye sends one request per second.
- Terms: the [Lichess terms](https://lichess.org/terms-of-service) allow "personal or commercial use" within reasonable limits. Commercial use: `allowed`. Storage: not stated.

### Codeforces

- Endpoint: `GET https://codeforces.com/api/user.info?handles=<name>&checkHistoricHandles=false` ([documentation](https://codeforces.com/apiHelp/methods#user.info)). No key.
- Missing: `{"status":"FAILED","comment":"handles: User with handle ... not found"}`. The wrapper is documented; the HTTP status (400) and exact text are `unverified`.
- Kept: handle, first and last name, country and city, rating, and friend count. The email, VK id, and OpenID fields are never kept.
- Rate limit: "at most 1 time per two seconds" ([source](https://codeforces.com/apiHelp)). nos-eye sends one request every 2 seconds.
- Terms: none found on the API pages. Storage and commercial use: not stated.

### Codeberg

- Endpoint: `GET https://codeberg.org/api/v1/users/<name>` (Forgejo API, [reference](https://codeberg.org/api/swagger)). No key.
- Missing: `404` with `{"message":"user redirect does not exist [name: ...]"}` (seen on 2026-12-19 with an invented name).
- Kept: id, login, full name, description, location, website, avatar, follower and following counts, and creation date. The answer carries an email address (a Codeberg no-reply address unless the user made one public), pronouns, and the last login time; none of them is kept.
- Rate limit: not documented. The answer headers state `ratelimit-policy: "baseline";q=2000;w=600`, 2,000 requests per 10 minutes (seen on 2026-12-19). nos-eye sends at most 1 per second.
- Terms: the [Terms of Use](https://codeberg.org/codeberg/org/src/branch/main/TermsOfUse.md) forbid doxxing and say that excessive traffic or resource use normally gets a warning first; they have no rule on API use, storage, or commercial use. Storage and commercial use: not stated. Checked on 2026-12-19.

### Profile data on username sites

When a username site's found page matches one of the extraction schemes in `src/nos_eye/profile/data/extractors.json`, the same page is read for profile fields; no extra request is sent. The schemes are adapted from [socid-extractor](https://github.com/soxoj/socid-extractor) (MIT, see [THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md)). The site's own rules apply as in the section above.

## Keyless infrastructure sources

These sources need no key. They were checked on 2026-12-18 by reading each operator's documentation and terms; no endpoint was called to find a rule. Where a page states no rule, it says `not stated` and names the page that was read.

What they add:

- Domains: subdomain lists (`anubis`, `thc`), the Microsoft Entra tenant (`entra`), and the Tranco rank (`tranco`). Deep scans add passive DNS (`robtex`, `mnemonic`) and public urlscan.io scans (`urlscan`).
- IP addresses: the announced prefix, its origin AS, and the registry's abuse contact (`ripestat`), and Tor relays (`tor`). Deep scans add DShield reports (`isc`) and passive DNS (`mnemonic`).
- Organizations: Legal Entity Identifier records (`gleif`), from `scan organization`.

Subdomains and passive DNS names are `weak` evidence: a list can be years old. Old IP addresses from passive DNS stay in the finding data only and are never scanned, because addresses are often reused by someone else.

### AnubisDB

- Endpoint: `GET https://anubisdb.com/anubis/subdomains/<domain>`, as the README gives it. The landing page also shows `/subdomains/<domain>`; nos-eye uses the README path.
- Response: a JSON array of names. nos-eye keeps names below the domain, at most 500.
- Not found: `404` or an empty array.
- Rate: the README says 60 requests per 10 seconds per source IP; nos-eye sends 1 a second. A `POST` to the same path adds names to the database; nos-eye never sends one.
- Terms: none found at https://github.com/jonluca/Anubis-DB or https://anubisdb.com. Storage and commercial use: `not stated`.

### ip.thc.org

- Endpoint: `POST https://ip.thc.org/api/v1/lookup/subdomains` with `{"domain": ..., "limit": 200}`. Response: `domains[{domain, last_seen_on}]` and `matching_records`.
- Rate: a 250-token burst refilled at 0.5 a second per IP (https://ip.thc.org/docs/); nos-eye sends 1 request every 2 seconds. `429` when exceeded.
- No registration or key. Terms or licence: none found. Storage and commercial use: `not stated`.

### Robtex free API (deep scans)

- Endpoint: `GET https://freeapi.robtex.com/pdns_forward?domain=<domain>`, newline-delimited JSON with `rrname`, `rrtype`, `rrdata`, `time_first`, `time_last`, and `count` (https://www.robtex.com/en/api).
- Rate: 10 requests per hour per IP. Over the limit the answer is `{"status": "ratelimited"}`, reported as `blocked`.
- Terms (https://www.robtex.com/en/terms) forbid excessive automated queries; nos-eye asks once per domain, in deep scans only. Storage and commercial use: `not stated`.
- Address lookups are left out: at 10 an hour, a scan with many addresses would stall.

### mnemonic passive DNS (deep scans)

- Endpoint: `GET https://api.mnemonic.no/pdns/v3/<domain or IP>?limit=200` (https://docs.mnemonic.no/service-integration-guides/passivedns/docs/public/01-public_api.html). Records have `query`, `answer`, `rrtype`, and first and last seen times in milliseconds.
- Rate: 10 requests a minute and 1000 a day without a key. Over the limit the API answers `402`, which nos-eye reports as `blocked`, never as `not_found`.
- Terms (https://docs.mnemonic.no/terms_of_service.html) describe the API as available to customers with an agreement, which contradicts the public documentation of keyless use. Storage and commercial use: `not stated`.

### urlscan.io search (deep scans)

- Endpoint: `GET https://urlscan.io/api/v1/search/?q=domain:<domain>&size=100` without a key (https://docs.urlscan.io/pages/api-intro). nos-eye keeps the page URL, domain, IP, AS, country, scan time, and a link to each result.
- Rate: per-IP quotas that are not published for unauthenticated use; `429` when exceeded.
- Terms (https://urlscan.io/terms/): personal, non-commercial use only. Commercial use: `forbidden`.
- Searching does not submit anything to urlscan.io; nos-eye never starts a scan.

### Microsoft Entra discovery document

- Endpoint: `GET https://login.microsoftonline.com/<domain>/v2.0/.well-known/openid-configuration`, redirects not followed (https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc). The tenant ID is read from `issuer`.
- Not found: an error with `AADSTS90002` (tenant not found). Any other `400` is an error.
- This is a public discovery document. nos-eye never calls the sign-in, token, or user endpoints of that host; this is the one connector the account-page test allows on a `login.` host.
- Rate: none documented for this endpoint. Terms: the Microsoft APIs terms of use (https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use) state no rule on storage or commercial use for it: `not stated`.

### Tranco list

- Endpoint: `GET https://tranco-list.eu/api/ranks/domain/<domain>`, which answers `{"ranks": [{"date", "rank"}]}` for about the past 30 days (https://tranco-list.eu/api_documentation). An empty list is `not_found`.
- Rate: 1 query a second; `429` over it, `403` when the service is unavailable. Both are `blocked`.
- Licence: none stated for API answers. Tranco combines other lists, some under CC BY-SA 4.0 (Chrome UX Report) and CC BY-NC 4.0 (Cloudflare Radar). nos-eye keeps one rank per domain in the local case database and copies none of that data into this project. Commercial use: `not stated`.

### RIPEstat Data API

- Endpoints: `network-info`, `prefix-overview`, and `abuse-contact-finder` at `https://stat.ripe.net/data/<call>/data.json?resource=<value>&sourceapp=nos-eye` (https://stat.ripe.net/docs/data_api).
- Rate: no request limit, but users of more than 1000 requests a day are asked to register, and at most 8 concurrent requests per IP. `status: maintenance` is `blocked`.
- Terms (https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/): use for network analysis, monitoring, and research; no repackaging or redistribution; commercial use only with written permission. Commercial use: `forbidden`. The docs warn that abuse contacts are often wrong or missing.

### Tor Onionoo

- Endpoint: `GET https://onionoo.torproject.org/details?search=<ip>&fields=...` (https://metrics.torproject.org/onionoo.html). nos-eye keeps only relays whose OR or exit addresses contain the address, and marks exits.
- Onionoo covers relays seen in the past week, so `not_found` means no relay recently, not never.
- Rate: none documented. Terms or licence: none found. Storage and commercial use: `not stated`.

### SANS Internet Storm Center (DShield) (deep scans)

- Endpoint: `GET https://isc.sans.edu/api/ip/<ip>?json` (https://isc.sans.edu/api/). A record with no reports, no targets, and no threat feeds is `not_found`.
- Rate: no strict limit, but `429` under load, after which ISC asks for a five-minute pause. nos-eye reports it as `blocked` and does not retry it.
- ISC asks clients to put contact details in the User-Agent. nos-eye deliberately sends none: every request carries only `nos-eye/<version>`, and no source can change that header. If ISC refuses a request for that reason (`401` or `403`), the result is `blocked`, never `not_found`.
- Licence: CC BY-NC-SA 4.0, with "do not resell". Commercial use: `forbidden`. Each finding names ISC as its source and links to the address's page. Data is kept only in the local case database, never copied into this project.

### GLEIF API (organizations)

- Endpoint: `GET https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]=<name>&page[size]=10` with `Accept: application/vnd.api+json` (https://www.gleif.org/en/lei-data/gleif-api).
- The filter matches the exact legal name. A match is `likely`, not `confirmed`: another company can have the same name in another country.
- nos-eye keeps the LEI, legal name, jurisdiction, country, city, legal form, category, statuses, dates, and BIC codes. It drops street addresses and postal codes.
- Rate: 60 requests a minute per user. Data: CC0 (https://www.gleif.org/en/meta/lei-data-terms-of-use). Storage and commercial use: `allowed`.

## Keyless reputation sources

### Filtering resolvers

- `dnsfilter` asks three public filtering resolvers and their unfiltered twins for the name's A record: Quad9 (9.9.9.9 against 9.9.9.10), Cloudflare for Families (1.1.1.2 against 1.1.1.1), and AdGuard DNS (94.140.14.14 against 94.140.14.140).
- A block is a filtered answer of `NXDOMAIN` (Quad9) or `0.0.0.0` (Cloudflare, AdGuard) while the unfiltered twin returns an address. A name the unfiltered resolver does not resolve is not compared.
- AdGuard's default servers also block ads and trackers, so an AdGuard block alone does not mean the name is malicious; the finding says so.
- A resolver that fails is reported as an `error` for that resolver; the others still count.
- Sources: https://quad9.net/support/faq/, https://developers.cloudflare.com/1.1.1.1/setup/, https://adguard-dns.io/kb/general/dns-providers/. None of the three states a rule for automated queries: `not stated`.
- Left out: CleanBrowsing, whose terms forbid automated queries (https://cleanbrowsing.org/terms), and DNS4EU, which is for individual citizens only (https://joindns4.eu/for-public).

### Spamhaus DBL and ZEN (DNS)

- Queries: `<domain>.dbl.spamhaus.org` and `<reversed IPv4>.zen.spamhaus.org`, A records, through the local resolver. `NXDOMAIN` is `not_found`. IPv6 is skipped.
- Return codes come from https://www.spamhaus.org/resource-hub/dnsbl/using-our-public-mirrors-check-your-return-codes-now/. PBL (`127.0.0.10`, `.11`) marks end-user address ranges by policy and is not a sign of abuse; the finding says so.
- Refusal codes `127.255.255.250` to `.252`, `.254` (query from a public or unattributable resolver), and `.255` (too many queries) are `blocked`, never a listing or `not_found`. A local resolver that forwards to 8.8.8.8 or 1.1.1.1 gets `.254`.
- Fair use (https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/): free for non-commercial use by small and medium organisations, from your own resolver; commercial use needs a data feed subscription. Commercial use: `forbidden`.

### Spamhaus DROP (deep scans)

- Files: `https://www.spamhaus.org/drop/drop_v4.json` and `drop_v6.json`, one JSON object a line with `cidr`, `sblid`, and `rir`, and a last `metadata` line (https://www.spamhaus.org/blocklists/do-not-route-or-peer/).
- The FAQ asks for automated downloads at least one hour apart. nos-eye keeps each file in memory for an hour and shares it across every scan of the process, so the web server fetches it at most once an hour. Each separate CLI process fetches it once.
- Terms (https://www.spamhaus.org/blocklists/drop-fair-use-policy/): free of charge, revocable, keep it up to date; the FAQ says it is "free for any use". Commercial use: `allowed`. ASN-DROP is not used.

### SpamCop Blocking List (DNS)

- Query: `<reversed IPv4>.bl.spamcop.net`, A record, through the local resolver. `127.0.0.2` is a listing, `NXDOMAIN` is `not_found`, and any other code is `unknown` ([source](https://www.spamcop.net/fom-serve/cache/291.html)). IPv6 and private addresses are `skipped`.
- The list holds addresses that recently sent mail SpamCop users reported. Listings expire on their own when the reports stop ([source](https://www.spamcop.net/fom-serve/cache/297.html)), so a listing describes the address now.
- SpamCop publishes no refusal codes and no rule for queries through public resolvers: both `unverified`. Storage and commercial use: not stated; the pages checked on 2026-12-19 give only a warranty disclaimer. nos-eye keeps the answer transient.

### Left out

| Source | Why |
|---|---|
| HackerTarget host search | The terms forbid storing results in any retrieval system (https://hackertarget.com/terms/), and the free cap is 20 queries a day. |
| subdomain.center | The API was down for a data refresh on 2026-12-18, its endpoint is not documented, and its policy allows personal use only. |
| CleanBrowsing | The terms forbid automated queries. |
| DNS4EU | For individual citizens only. |
| Cisco Umbrella top 1 million | No terms or licence found, served over plain HTTP as a million-row file. Tranco covers domain rank. |
| Tor bulk exit list | Onionoo answers per address, with relay details. |
| ip.thc.org reverse DNS | Its JSON shape is not documented. |
| Robtex address lookups | 10 requests an hour is too few for scans with many addresses. |
| Docker Hub user lookups | The [API reference](https://docs.docker.com/reference/api/hub/latest/) says most endpoints need authentication and does not document a public user endpoint, and the [terms](https://www.docker.com/legal/docker-terms-service/) grant use "for internal purposes" (checked 2026-12-19). Docker Hub stays a username site. |
| Firebase database guessing | Reading `<name>.firebaseio.com/.json` downloads the database's data, which the active-check rules forbid. |

## Keyed threat intelligence (opt-in)

Each source here needs a free key and is opt-in: it joins a scan only when its key is set, and is left out of the plan otherwise, so a scan without keys sends nothing to these services. They were checked on 2026-12-18 from each operator's documentation and terms; no endpoint was called.

A lookup is not passive. The service learns which indicator was asked about, and VirusTotal states that every indicator queried through its API "will be scanned and added to the VirusTotal dataset". Do not set these keys for a case whose targets must stay confidential.

A rejected key is `blocked` with the name of the variable to fix. A quota answer (`429`) is retried and then `blocked`. A status nos-eye does not know is `unknown`. None of them is `not_found`.

Where they run: domains get `virustotal`, `otx`, `urlhaus`, `threatfox`, and `safebrowsing`; IP addresses get `abuseipdb`, `otx`, `urlhaus`, and `threatfox`. A deep scan adds `safebrowsing`, `urlhaus`, `threatfox`, and `otx` for hosts, and `virustotal` and `greynoise`, the two smallest quotas, for IP addresses. Private addresses are skipped without a request.

### VirusTotal API v3

- Endpoints: `GET https://www.virustotal.com/api/v3/domains/<name>` and `/ip_addresses/<ip>`, key in the `x-apikey` header (https://docs.virustotal.com/reference/domain-info).
- nos-eye keeps the last analysis counts (malicious, suspicious, harmless, undetected, timeout), a verdict made from them, the community reputation and votes, the category names, the analysis date, and for an address its AS, network, and country. `404` is `not_found`; `401` is `blocked`.
- Public API: 500 requests a day and 4 a minute (https://docs.virustotal.com/reference/public-vs-premium-api). nos-eye sends 1 every 15 seconds.
- Terms: the public API "must not be used in commercial products or services". Commercial use: `forbidden`. The terms page now points to the Google Cloud terms; a storage rule for API answers was not found: `not stated`.

### AlienVault OTX

- Endpoint: `GET https://otx.alienvault.com/api/v1/indicators/<domain|hostname|IPv4|IPv6>/<value>/general`, key in `X-OTX-API-KEY` (https://otx.alienvault.com/assets/static/external_api.html; the header name comes from the official Python SDK).
- nos-eye keeps each pulse's name, dates, tags, and link, and the allow lists that name the indicator. No pulse is `not_found`, and the message names any allow list. Pulses are written by users and not reviewed, so the finding is `weak`.
- The field names `pulse_info` and `validation` come from the SDK and responses described by the vendor, not from a published schema: `unverified`. A different shape is reported as an error.
- Rate: a LevelBlue blog post gives 10,000 requests an hour with a key; nos-eye sends 2 a second.
- Terms (https://www.levelblue.com/terms/otx-eula): "free to end users for non-commercial use". Commercial use: `forbidden`. Storage: `not stated`.

### AbuseIPDB API v2

- Endpoint: `GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90`, key in the `Key` header, `Accept: application/json` (https://docs.abuseipdb.com/).
- nos-eye keeps the confidence score, report and reporter counts, the last report date, the allow-list flag, usage type, ISP, domain, Tor flag, and country. No reports in 90 days is `not_found`. A score below 50 is `weak`.
- Free plan: 1,000 checks a day; `429` with `Retry-After` over the limit.
- Terms (https://www.abuseipdb.com/legal): free plans may not be used for commercial purposes, and the data may not be resold. Commercial use: `forbidden`.

### GreyNoise Community API

- Endpoint: `GET https://api.greynoise.io/v3/community/<ipv4>`, key in the `key` header (https://docs.greynoise.io/docs/using-the-greynoise-community-api). IPv6 is skipped.
- `404` means GreyNoise has not seen the address scanning and it is not a known business service: `not_found`. nos-eye keeps `noise`, `riot`, the classification, the name, and the last seen date.
- A free account has 50 lookups a week, shared with the web UI, and needs a business email address for API access. So it runs in deep scans only.
- Terms (https://www.greynoise.io/terms): free subscriptions are for non-commercial purposes. Commercial use: `forbidden`.

### abuse.ch URLhaus and ThreatFox

- One key, `ABUSECH_AUTH_KEY`, from the abuse.ch Authentication Portal, sent in the `Auth-Key` header.
- URLhaus: `POST https://urlhaus-api.abuse.ch/v1/host/` with the form field `host` (https://urlhaus-api.abuse.ch/). `no_results` is `not_found`. nos-eye keeps up to 100 URLs with their status, date, threat, and tags, the online count, and the DBL and SURBL listings. The documented sample misspells `query_status` as `query_staus`; both are read.
- ThreatFox: `POST https://threatfox-api.abuse.ch/api/v1/` with `{"query": "search_ioc", "search_term": <value>, "exact_match": true}` (https://threatfox.abuse.ch/api/). The value for no match is not documented; `no_result` and `no_results` are read as `not_found`, any other status is `unknown`. Indicators stored as `ip:port` may not match an exact search for the address alone: `unverified`.
- Rate: no number is documented; the terms ask for volumes reasonable for non-commercial use. nos-eye sends 1 request a second to each.
- Terms (https://abuse.ch/terms-of-use/): free of charge under fair use; commercial use may need a paid subscription. nos-eye records commercial use as `forbidden` to be safe.

### Google Safe Browsing Lookup API v4

- Endpoint: `POST https://safebrowsing.googleapis.com/v4/threatMatches:find?key=<key>` (https://developers.google.com/safe-browsing/v4/lookup-api). The key can only go in the query string; nos-eye registers it as a secret, so the gateway and every log record show it redacted.
- nos-eye checks the site's home page over HTTP and HTTPS for malware, social engineering, unwanted software, and potentially harmful applications. An empty answer is `not_found`. A `400` with `API_KEY_INVALID` is `blocked`.
- Quota: shown only in the Cloud console: `unverified`.
- Terms (https://developers.google.com/safe-browsing/v4/usage-limits): non-commercial use only; commercial use goes through the Web Risk API. A warning must credit Google and link the advisory, and is valid only while the answer's cache time lasts. The finding carries the advisory link and its date.

### urlscan.io with a key

`urlscan` works without a key. With `URLSCAN_API_KEY` set it sends the key in the `api-key` header, so the search uses the account's own quota. A rejected key is `blocked`. The rules above for urlscan.io still apply.

### Left out

| Source | Why |
|---|---|
| SecurityTrails | Its terms, pricing, and account pages refused automated reading (403) on 2026-12-18, so the free plan's quota and its commercial and storage rules could not be checked. |
| CrowdSec CTI | No terms page was found (every candidate returned 404). The free community key allows 120 lookups a month. |
| Shodan host lookups | The help pages say an IP lookup needs at least a paid Membership, and the terms page returned 404. InternetDB already covers free IP lookups. |
| Google Custom Search JSON API | Closed to new customers and shut down on 2027-01-01. |

## Active checks (authorized domains only)

These checks do not read published data; they guess names and open connections. Each one runs only on a domain, or a host below a domain, marked authorized in the case scope (`nos-eye scope add <case> domain <domain> --authorized`). Anywhere else the engine records them as `skipped` with the reason. Mark a domain authorized only when you own it or have written permission to test it. Written on 2026-12-19; no external service publishes rules for these checks, so the notes below are nos-eye's own limits.

### subdomain-guess

- Looks up about 150 common host names (`www`, `api`, `vpn`, `staging`, ...) under the domain, through the system resolver, at most 20 lookups a second and 10 at a time. The word list was written for nos-eye.
- An A query comes first; AAAA is asked only when the name exists without an A record. NXDOMAIN means the name does not exist.
- A random name (`nos-eye-check-<random>`) is looked up first. When it resolves, the zone has a wildcard record, and guessed names that resolve to any of the wildcard addresses are dropped; the result says how many.
- Each name that resolves is a `guessed_subdomain` finding linked to a new host, which the scan then follows like any other host in scope.
- A lookup that fails (timeout, SERVFAIL) makes the source `unknown` with the number of names it could not check, never `not_found`. A failed wildcard check is an error, because without it no answer can be trusted.

### bucket-guess

- Bucket names: the domain's first label with 18 suffixes (`""`, `-backup`, `-assets`, `-static`, `-uploads`, `-logs`, `-dev`, `-staging`, `-prod`, `-public`, `-private`, ...), the domain with dashes (`example-com`), the domain itself, and `www.<domain>`. Names that start with `xn--` are left out, since S3 refuses them.
- Amazon S3: `GET https://s3.amazonaws.com/<bucket>` without credentials and without following redirects. `404 NoSuchBucket` means no bucket; `403` means a private bucket; `301` or `307` means a bucket in another region (the region comes from `x-amz-bucket-region` when S3 sends it); `200` means the bucket lists its contents to anyone.
- Google Cloud Storage: `GET https://storage.googleapis.com/<bucket>`, read the same way (`401` and `403` are private).
- Azure Blob Storage: an A lookup of `<account>.blob.core.windows.net` for 9 account names (the label with `storage`, `backup`, `data`, ... appended, letters and digits only). A name that resolves is a storage account; nothing is requested from it.
- For a public listing nos-eye keeps the number of objects on the first page, at most 10 object names, and whether the listing goes on. It never downloads an object.
- A bucket name is global: anyone can own `example-backup`. These findings are `weak`, except a Google Cloud Storage bucket named like a domain, which Google creates only for someone who has verified that domain (`likely`).
- Any other answer is an error. A rate limit (`429` or `503` after the retries) is `blocked`. Buckets found before a failure are kept.
- The AWS Acceptable Use Policy forbids probing systems without authorization; the requests here are ordinary anonymous requests, but run the check only on names you are entitled to test.

### portscan

- Deep scans only. Resolves the domain or host (A and AAAA), keeps up to 4 public addresses, and opens a TCP connection to 27 common ports on each: 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017.
- The connection is closed as soon as it opens. Nothing is sent and nothing is read: no banner, no service probe, no login.
- Private, loopback, link-local, and other non-public addresses are never probed, also when a name resolves to them.
- Ports are `open` (accepted), `closed` (refused), `filtered` (no answer within 3 seconds), or `unreachable` (this machine has no route, for example IPv6 without IPv6). Each address with an open port is an `open_ports` finding; `exposed` lists the open services that are rarely meant to face the internet (telnet, SMB, databases, RDP, VNC, Docker, Redis, Elasticsearch, Memcached, MongoDB).
- At most 10 connections a second; each counts against the scan's request budget. An address this machine cannot reach at all makes the source an error, never `not_found`.
- An address of a CDN or shared host belongs to its provider, not to the domain owner. Check whose address it is (the `rdap` and `asn` findings) before acting on a result.

### tls-check

- Resolves the domain or host (A, then AAAA) and uses its first public address. Port 443 only.
- One handshake with default settings and full verification (system trust store, host name match) gives the negotiated version and the certificate: subject common name, issuer, number of DNS names, expiry, and days left. A verification failure keeps the reason (for example, a self-signed or expired certificate) and marks the result untrusted.
- Then one handshake for each of TLS 1.0, 1.1, 1.2, and 1.3, without verification, to see which versions the server accepts. `true` means accepted, `false` means the server refused it, `null` means no answer. This machine's OpenSSL must still allow TLS 1.0 and 1.1 at security level 0 for those two to be meaningful; when it does not, the server looks like it refused them.
- Only the handshake happens: no HTTP request, nothing is read after it. Non-public addresses are never contacted.
- `issues` lists TLS 1.0 or 1.1 accepted, TLS 1.3 not supported, an untrusted certificate, and a certificate that expires within 30 days or has expired.
- Port 443 closed is `not_found`. No answer, or a refused handshake with default settings, is `unknown`; an address this machine cannot reach is an error.

### waf

- One `GET https://<domain>/`, without following redirects, with nos-eye's normal User-Agent. Any status counts: a block page is itself an answer. No query string, no attack-like path, no payload.
- Products are named from response header names, a few header values (`server`, `via`, `x-cdn`), and cookie names: Cloudflare, Akamai, Amazon CloudFront, AWS Elastic Load Balancing, Fastly, Imperva, Sucuri, F5 BIG-IP, Azure Front Door, Google Cloud Load Balancing, Barracuda, DDoS-Guard, Vercel, and Netlify. The signatures were written for nos-eye from the vendors' documented header and cookie names.
- Kept: the URL, the status code, and for each product its name, its role (`waf`, `cdn`, `cdn_waf`, `load_balancer`, `hosting`), and the names of the headers and cookies that matched. Never header values, cookie values, or the body.
- The findings are `likely`: any server can send such headers. A WAF that adds no header is not detected, so `not_found` means no known signature, not that no WAF is there.

### nuclei

- Deep scans only. Runs the nuclei scanner (https://github.com/projectdiscovery/nuclei, MIT) if it is installed: on the `PATH`, or named by `NOS_EYE_NUCLEI`. Otherwise the source is `skipped` with install instructions. nuclei is a separate program, not a Python dependency. Install it from the project's releases, then run `nuclei -update-templates` once to get the templates (https://github.com/projectdiscovery/nuclei-templates, MIT).
- The domain must resolve to a public address. nuclei runs with `-restrict-local-network-access`, so it does not follow a redirect or a DNS answer into a private network.
- Templates: only `http/exposures/`, `http/misconfiguration/`, `http/technologies/`, `http/takeovers/`, `ssl/`, and `dns/`; protocol types `http`, `ssl`, and `dns`. CVE templates are not used.
- Excluded tags, even inside those folders: `intrusive`, `fuzz`, `dast`, `dos`, `bruteforce`, `brute-force`, `default-login`, `rce`, `sqli`, `xss`, `lfi`, `ssrf`, `oast`, and `headless`. Interactsh (OAST callbacks) is off, and so are update checks.
- At most 10 requests per second, 5 templates at a time, 10 seconds per request, and 15 minutes in all. The User-Agent is nos-eye's.
- Kept for each match: template id, name, severity, matched URL, type, matcher name, up to 10 tags, and up to 3 reference URLs. Requests, responses, and extracted values are never read into nos-eye (`-omit-raw`, and the parser keeps only the fields above). At most 200 matches, ordered by severity.
- A non-zero exit is an error with nuclei's last error line; output that is not nuclei results is `unknown`, never `not_found`. Matches are `likely`: templates can report false positives.

### leakix

- `GET https://leakix.net/domain/<domain>` with the `api-key` header (https://docs.leakix.net/docs/api/domain/). Needs `LEAKIX_API_KEY` (a free account) and runs only on an authorized domain.
- Rate: the API asks for about 1 request per second and answers `429` with `x-limited-for` beyond that; the terms set 60 requests a minute per address. `204` means nothing indexed.
- Terms (https://leakix.net/terms-and-conditions, read 2026-12-19): use the data only to find and fix vulnerabilities; no commercial use without a written agreement; no redistribution; personal data only within those purposes. So results are `transient` and commercial use is `forbidden`.
- Kept from each service or leak event: host, address, port, protocol, time, the LeakIX plugin that found it, the software name and version, and for leaks the type, severity, stage, and dataset size (rows, files, bytes, collections). Never the event summary, HTTP headers, location, or the credentials field: those can hold the leaked data itself.
- Two findings: `leakix_leaks` and `leakix_services`, at most 100 events each, leaks ordered by severity. They are `likely`: an event shows what LeakIX saw at that time, and it may have been fixed since.

## Username sites

- Each site in `src/nos_eye/username/data/sites.json` is a connector named `site:<id>`. It sends one GET request to the public profile page (or the probe URL the site list gives) and applies the decision rule in PLAN.md section 9: 403, 429, a challenge header, or a bot-protection page is `blocked`; otherwise the site's `found` and `missing` signals decide, and anything else is `unknown`.
- The list is imported from Sherlock and Maigret (MIT) by `tools/import_sites.py`. Entries are left out when they need custom headers, POST requests, a login, or a shared forum engine, when upstream marks them as disabled or protected, when they are adult, dating, health, religion, politics, or similar sensitive categories, when they are not https, or when they rank below 100,000 in Maigret. See [THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md).
- Only `verified` sites are checked by default; `--all-sites` adds unverified ones with weak confidence. `tools/check_sites.py` verifies a site when its known username is found and a random username is not, and fails it when a random username is ever found.
- Rate: nos-eye sends at most one request per second to each site. Site terms differ and are not checked one by one, so storage is `transient` and commercial use is treated as `forbidden`, the stricter setting. Many large sites forbid commercial use of collected profile data, and nos-eye does not claim otherwise for any of them.
- A found account means the name is taken on that site, not that it belongs to the same person. Findings say so in their confidence reason.

## Search APIs for dorks

Dorks run in `links` mode by default: nos-eye builds search links for the user to open and sends nothing. `--mode api` sends the queries to one search API. nos-eye never requests a search engine's result pages, as AGENTS.md forbids.

### Brave Search API

- Endpoint: `GET https://api.search.brave.com/res/v1/web/search` with `q`, `count=20`, and `text_decorations=false`, and the key in the `X-Subscription-Token` header.
- Key: required, `BRAVE_API_KEY`. Without it every dork is `skipped` with the reason.
- Rate: nos-eye sends at most 1 request per second. The current Search plan allows 50 requests per second, costs $5 per 1,000 requests, and includes $5 of free credit each month ([pricing](https://api-dashboard.search.brave.com/app/plans), checked 2026-12-18); the slower rate keeps a dork run from spending the credit at once. The API answers 429 when a quota is used up, which nos-eye reports as `blocked`.
- Storage: the [terms of service](https://api-dashboard.search.brave.com/terms-of-service) do not allow storing search results except where a storage-rights plan says so. nos-eye treats Brave results as `transient`: they are printed once and never go into the case database. An `--out` file gets each query, its answer, and the number of results, but not the results themselves. `--save` is refused.
- Operators: `site:`, `filetype:`/`ext:`, `intitle:`, `inbody:`, `inpage:`, `-`, quotes, and `OR` ([source](https://search.brave.com/help/operators)). Parentheses are not documented, so dorks that group with parentheses are `skipped` for Brave.
- Commercial use: allowed under the API terms (version of 2026-09-01) on a paid plan. Checked on 2026-12-18.

### Mojeek Search API

- Endpoint: `GET https://api.mojeek.com/search` with `q`, `api_key`, `fmt=json`, and `t=20`. An `ERROR: ... limit ...` status is `blocked`; any other error status is `error`.
- Key: required, `MOJEEK_API_KEY`.
- Rate: nos-eye sends at most 1 request per second. Plan quotas depend on the plan; a limit error is reported as `blocked`.
- Storage: the [API terms](https://www.mojeek.com/about/legal/api-terms.html) allow storing results only on a plan with storage rights; without them a cache of at most one hour for the same user is allowed. nos-eye writes results to the case, and into an `--out` file, only with `--save`, which the user should use only on a plan with storage rights. Without it an `--out` file gets only the number of results. Saved results are `weak` findings.
- Operators: `site:`, `intitle:`, `inurl:`, `intext:`, `inanchor:`, `-`, and quotes ([source](https://docs.mojeek.com/search-operators)). No `OR`, no `filetype:`, no parentheses: dorks using them are `skipped`.
- Commercial use: allowed under the API terms. Checked on 2026-12-18.

## Email checks

`nos-eye scan email` runs three sources. None of them sends mail or contacts a login, sign-up, or password-reset page; a unit test checks every request of a full email scan and every URL in the username site list for such paths.

### Email DNS

- The address syntax is checked locally (RFC 5322 dot-atom local part, a domain with a dot, at most 254 characters). Role accounts such as `support@` and subaddresses such as `name+tag@` are marked.
- Then the domain's MX, SPF (`TXT`), and DMARC (`_dmarc` TXT) records are looked up through the local resolver, as the `dns` connector does. Findings are stored on the domain, which is recorded but scanned further only if it is in scope.
- An existing MX record means the domain accepts mail, not that the mailbox exists. nos-eye never connects to the mail server to find out.

### Gravatar

- Endpoint: `GET https://api.gravatar.com/v3/profiles/<sha256>` ([documentation](https://docs.gravatar.com/rest/api-data-specifications/)). The hash is SHA-256 of the trimmed, lowercased address, as the documentation requires, so the address itself is not sent.
- Key: optional, `GRAVATAR_API_KEY`, sent as `Authorization: Bearer`. With a key the documented limit is 1,000 profile requests per hour; nos-eye sends at most one request every 4 seconds. The limit without a key is not published (checked 2026-12-18).
- A 404 is `not_found`. A 429 is `blocked`.
- Without a key the response lists only some verified accounts. nos-eye stores `number_verified_accounts`, the total Gravatar gives, and says in the run messages when the list was cut short.
- Kept fields: the hash, profile URL, avatar URL, and the accounts Gravatar lists as verified (service name and URL, hidden ones left out). Display name, location, biography, job, company, and contact details are never stored.
- Terms: the documentation links Automattic's [guidelines and API terms](https://developer.wordpress.com/guidelines/) (updated 2026-12-17). They allow caching and storing data if it is refreshed at reasonable intervals and users are told how it is kept. They forbid excessive calls, marketing competing products with the data, and passing data to governments for intelligence or surveillance. Commercial use is not otherwise restricted: `allowed`. Each new scan fetches the profile again. Checked on 2026-12-18.

### keys.openpgp.org

- Endpoint: `GET https://keys.openpgp.org/pks/lookup?op=index&options=mr&search=<email>` (HKP machine-readable index) ([source](https://keys.openpgp.org/about/api)).
- The server only returns keys whose owner confirmed the address, so a match is the owner's own publication.
- Rate limit: "Requests by email address are limited to one request per minute", with a burst window of 50 ([source](https://keys.openpgp.org/about/api)). nos-eye sends 1 request per minute.
- Kept: fingerprint, algorithm, key size, creation and expiry dates, revocation, and the email addresses on the key. Names in user IDs are dropped.
- Storage and commercial use: not stated. The site has no terms page (`/about/terms` answers 404); the [privacy policy](https://keys.openpgp.org/about/privacy) says addresses are published only with the owner's double opt-in and can be withdrawn at any time (checked 2026-12-18).

### Have I Been Pwned (HIBP)

- Endpoint: `GET https://haveibeenpwned.com/api/v3/breachedaccount/<url-encoded address>?truncateResponse=false` with the `hibp-api-key` header and nos-eye's own user agent ([documentation](https://haveibeenpwned.com/API/v3)).
- Key: required, `HIBP_API_KEY` (a paid subscription). Without it the source is `skipped` with the reason "Set HIBP_API_KEY to use hibp.", and the scan still exits 0.
- A 404 is `not_found`, reported as "HIBP has no publicly disclosable breach for this address. That does not prove it was never in one.", because HIBP's documentation says a 404 does not prove that. A 401 (rejected key) and a 429 are `blocked`.
- Rate: depends on the subscription and is returned by HIBP's subscription status API. nos-eye sends at most 10 requests per minute, the lowest plan's rate, which every plan allows.
- Stored fields: the breach's name, title, domain, breach date, date added, number of addresses, data types, flags, and whether the data types include passwords or other sign-in data (passwords, password hints, historical passwords, auth tokens, security questions), as PLAN.md section 7 allows. The HTML description and logo are not kept. Breaches HIBP marks as unverified or fabricated are kept with `weak` confidence. No breached data is downloaded or searched.
- `hibp-pastes`: `GET https://haveibeenpwned.com/api/v3/pasteaccount/<url-encoded address>` with the key. Kept: the paste site, title, date, and number of addresses in the paste. The paste id is not kept, so nos-eye never links to the pasted text. A 404 is `not_found` with the same caution as breaches.
- `hibp-stealer-email`: `GET https://haveibeenpwned.com/api/v3/stealerlogsbyemail/<url-encoded address>` with the key. Needs a Pro subscription, and HIBP answers only when the address's domain is verified in the key owner's dashboard; nos-eye runs it only when that domain is marked authorized in the case scope (`needs_authorization`). Returns the website domains an infostealer captured the address's credentials for. A 403 is `blocked` with a hint.
- License: breach data is CC BY 4.0 and must be attributed to Have I Been Pwned with a link. Every breach finding names haveibeenpwned.com as its evidence and in its confidence reason, and the terminal report titles the table with the source. The [acceptable use](https://haveibeenpwned.com/API/v3#AcceptableUse) rules forbid harming breach victims and impersonating user agents. Checked on 2026-12-18.

### HIBP breach catalog, domain search, and stealer logs

These sources check a domain's breach exposure for early defense. They follow the AGENTS.md rule for breach data: official API only, no credentials kept, and whole-domain checks only on authorized domains. All facts below are from the [API documentation](https://haveibeenpwned.com/API/v3), checked on 2026-12-18.

- `hibp-catalog`: `GET https://haveibeenpwned.com/api/v3/breaches?Domain=<domain>`. No key. It lists breaches of the service on that domain, not of people. Kept: name, title, breach date, date added, number of addresses, data types, and flags (verified, fabricated, sensitive, spam list, malware, stealer log). The HTML description is not kept. An empty list is `not_found`. Runs on every in-scope domain in a normal scan. The documentation states no rate limit for the catalog; nos-eye sends at most 10 requests per minute.
- `hibp-domain`: `GET https://haveibeenpwned.com/api/v3/breacheddomain/<domain>` with `HIBP_API_KEY`. HIBP answers only for a domain verified in the key owner's dashboard (DNS record, meta tag, or email), and returns `{alias: [breach names]}`. A 404 is `not_found`; a 403 (domain not verified, or larger than the subscription allows) and a 401 are `blocked` with a hint. The breach names are then joined with the public catalog (`GET /api/v3/breaches`, no key; its size is not documented, and nos-eye accepts up to 16 MB), as the documentation suggests, so each breach gets its own finding with its date, data types, and the aliases in it, and the summary counts the addresses whose breaches exposed sign-in data. If the catalog read fails, the summary is kept and the source reports the failure. There is no formal rate limit, but HIBP asks for infrequent queries, usually after a new breach, so nos-eye sends at most 2 requests (search and catalog) every 2 minutes.
- `hibp-stealer` (deep scans): `GET https://haveibeenpwned.com/api/v3/stealerlogsbyemaildomain/<domain>` with `HIBP_API_KEY`. Needs a Pro subscription and a verified domain. Returns `{alias: [website domains]}`: the sites whose credentials an infostealer captured. HIBP's documentation states there is no endpoint that returns passwords. The domain-based stealer log searches have their own, lower limit, and the number is `unverified`; nos-eye sends at most 1 request per minute.
- `hibp-stealer-customers` (deep scans): `GET https://haveibeenpwned.com/api/v3/stealerlogsbywebsitedomain/<domain>` with `HIBP_API_KEY`. Needs a Pro subscription and a verified domain. Returns the email addresses whose credentials an infostealer captured while they signed in to the domain's website: the site's customers at risk of account takeover. These addresses belong to third parties, so nos-eye keeps only their number and a count per email domain; the list itself stays in the HIBP dashboard.
- Scope: all keyed domain sources are marked `needs_authorization`, so the engine runs them only on a domain that equals, or lies below, a domain marked authorized in the case scope. Otherwise they are `skipped` with the reason, and no request is sent.
- Stored fields for the keyed sources: the number of addresses, each alias (the part before the @) with its breach or website names, and totals per name. At most 2,000 aliases are kept per finding, and the finding says when the list was cut.
- License and use: as for `hibp` above. CC BY 4.0 attribution is in every finding's confidence reason and the terminal report's table title. The acceptable use rules forbid using the data to harm breach victims.
- Not added: Hudson Rock. Its keyless OSINT endpoint is not in its official documentation, the documented API returns passwords and machine details, and its [terms](https://www.hudsonrock.com/tos) do not cover API use, storage, or commercial use (checked 2026-12-18). Its username site entry was removed in the previous change for the same reason.
