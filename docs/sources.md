# Sources

The rules for each source that nos-eye queries, taken from the source's own pages. Each connector copies these values into its `ConnectorMeta`. When a rule could not be found on an official page it is marked `unverified`. That is not a guess in either direction, and the connector uses the stricter setting.

`storage` decides whether the gateway may write raw responses to the disk cache. It does not affect findings, which the engine stores in the case database.

Rules were checked on 2026-12-17.

## Summary

| Source | Connector | Rate used by nos-eye | Storage | Commercial use |
|---|---|---|---|---|
| DNS | `dns` | Local resolver, no HTTP | not applicable | allowed |
| crt.sh | `crtsh` | 5 requests per minute | transient (unverified) | unverified |
| RDAP via rdap.org | `rdap` | 1 request per second per host | transient (unverified) | unverified |
| Wayback CDX | `wayback` | 15 requests per minute | transient (unverified) | unverified |
| Cert Spotter | `certspotter` | 10 requests per hour | transient (unverified) | forbidden without an account |
| Shodan InternetDB | `internetdb` | 1 request per second | transient (unverified) | forbidden |

## DNS

- Queries go to the resolver configured on the machine, through dnspython. No third-party service is involved.
- Records: A and AAAA for every name in scope. MX, NS, TXT, and `_dmarc` TXT for domains only.
- No terms apply. The DNS row in the audit log uses the queried name as its host.

## crt.sh

- Operator: Sectigo.
- Endpoint: `GET https://crt.sh/?q=%.<domain>&output=json&deduplicate=Y`. The `%.` prefix matches every name below the domain.
- Response: a JSON array. Each object has `id`, `issuer_name`, `common_name`, `name_value` (names separated by newlines), `serial_number`, `not_before`, `not_after`, and `entry_timestamp`. The JSON output has no SHA-256 fingerprint, so crt.sh results do not create `certificate` entities. They are stored as findings with the crt.sh ID.
- `name_value` can contain email addresses from S/MIME certificates. The connector drops every value that is not a host name.
- Rate limit: the maintainer stated "The current per-IP address rate limit is 5 requests per minute" in the crt.sh group in June 2023 ([source](https://groups.google.com/g/crtsh/c/QXQFoy331pE)). The same post says HTTP 502 responses are common. No newer limit is published.
- Terms: no terms page exists on crt.sh. In 2017 the operator wrote that the aim is to make the data "freely available to everyone" and that abusive users may be blocked ([source](https://groups.google.com/g/certificate-transparency/c/6IJ8eVBr9ro)).
- Storage: `unverified`. Commercial use: `unverified`.
- Timeout: 60 seconds, because responses are often slow.

## RDAP via rdap.org

- Endpoint: `GET https://rdap.org/domain/<name>` and `GET https://rdap.org/ip/<address>` ([source](https://about.rdap.org/)). rdap.org answers 302 with the authoritative registry's URL, and the gateway follows it.
- Redirect targets: the gateway only follows a redirect to a host listed in the IANA bootstrap files ([RFC 9224](https://www.rfc-editor.org/rfc/rfc9224)): `https://data.iana.org/rdap/dns.json`, `ipv4.json`, and `ipv6.json`. The connector downloads the file it needs once per scan.
- Status codes on rdap.org: 404 means rdap.org knows no authoritative server, which nos-eye reports as `unknown`. A 404 from the registry itself is `not_found`. 429 is a temporary rate limit.
- Rate limit: "Cloudflare limits clients to a maximum of 10 requests in 10 seconds" ([source](https://about.rdap.org/)). nos-eye sends at most 1 request per second to each host. Registry limits vary and are `unverified`.
- Terms: rdap.org publishes no terms of use. Registry terms differ per registry and are `unverified`.
- Storage: `unverified`. Commercial use: `unverified`.
- Personal data: only the registrar of a domain and the organization of an IP network are kept. Contact entities (registrant, administrative, technical, abuse) are never stored. For an IP network, the holder's name is kept only when its vCard says `kind: org`.

## Wayback CDX

- Endpoint: `GET https://web.archive.org/cdx/search/cdx?url=<domain>&matchType=domain&output=json&fl=original,timestamp,statuscode,mimetype&collapse=urlkey&limit=100` ([documentation](https://github.com/internetarchive/wayback/blob/master/wayback-cdx-server/README.md)).
- Response: a JSON array whose first row holds the field names. An empty array means no captures.
- Results are capped at 100 unique URLs per domain.
- Rate limit: no number is published. The Internet Archive asks automated tools to "Honor `429 Too Many Requests` responses and `Retry-After` headers" ([source](https://archive.org/developers/bots.html)). nos-eye's own limit of 15 requests per minute is a choice, not a published rule.
- Terms: the [terms of use](https://archive.org/about/terms) could not be loaded on the check date. The 2014 change log quotes the terms as limiting use to "noninfringing or fair use under copyright law" ([source](https://blog.archive.org/2014/12/30/update-to-terms-of-use/)). Whether that text is still current is `unverified`.
- Storage: `unverified`. Commercial use: `unverified`.

## Cert Spotter (SSLMate)

- Endpoint: `GET https://api.certspotter.com/v1/issuances?domain=<domain>&include_subdomains=true&expand=dns_names&expand=issuer` ([documentation](https://sslmate.com/help/reference/ct_search_api_v1)). Only the first page is read.
- Response: a JSON array of issuances with `id`, `tbs_sha256`, `cert_sha256`, `dns_names`, `not_before`, `not_after`, `revoked`, and `issuer.friendly_name`. `cert_sha256` is used as the `certificate` entity.
- Rate limit: the free plan allows "10 full-domain queries / hour" ([source](https://sslmate.com/ct_search_api/)). nos-eye uses Cert Spotter only as a fallback when crt.sh fails, so one scan normally makes zero or one request.
- Terms: without an account, queries are allowed "for personal or evaluation purposes" ([source](https://sslmate.com/ct_search_api/)). That is recorded as `commercial_use = forbidden`.
- Storage: `unverified`.

## Shodan InternetDB

- Endpoint: `GET https://internetdb.shodan.io/<ip>` ([source](https://internetdb.shodan.io/)). No key is needed.
- Response: `ip`, `ports`, `cpes`, `hostnames`, `tags`, and `vulns`. A 404 means Shodan has no data for the address.
- Data is updated once a week. nos-eye only reads it and does not scan anything itself.
- Rate limit: bursts of up to 10,000 requests per second are allowed ([source](https://book.shodan.io/developer-apis/internetdb/)). nos-eye sends at most 1 request per second.
- Commercial use: `forbidden`. "It's free for non-commercial use", and making money with it needs an enterprise license ([source](https://internetdb.shodan.io/)).
- Attribution: Shodan's [terms of service](https://static.shodan.io/legal/terms.html), section 6.7, require attributing included data to Shodan. Reports name the source of every finding.
- Storage: `unverified`.
