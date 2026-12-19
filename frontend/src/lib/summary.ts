/**
 * One readable line for a finding, built from the fields that matter for its kind.
 *
 * The finding tables show this line, so a reader can tell two findings of the same
 * kind apart without opening them. Kinds without a rule fall back to the first few
 * fields of the data.
 */

type Data = Record<string, unknown>;

function text(value: unknown): string | null {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return null;
}

function num(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function items(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/** "a, b, c and 4 more" for the first few entries of a list. */
export function listed(values: string[], shown = 3): string {
  const kept = values.filter(Boolean);
  if (kept.length <= shown) return kept.join(", ");
  return `${kept.slice(0, shown).join(", ")} and ${kept.length - shown} more`;
}

function strings(value: unknown): string[] {
  return items(value)
    .map((item) => text(item))
    .filter((item): item is string => item !== null);
}

/** Names from a list of objects, such as the packages an npm account publishes. */
function names(value: unknown, key = "name"): string[] {
  return items(value)
    .map((item) => (item && typeof item === "object" ? text((item as Data)[key]) : text(item)))
    .filter((item): item is string => item !== null);
}

function date(value: unknown): string | null {
  const raw = text(value);
  return raw ? raw.slice(0, 10) : null;
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
}

/** "12 of 200" when a source returned only part of what it holds. */
function partOf(data: Data, one: string, many = `${one}s`): string | null {
  const shown = num(data.count);
  const total = num(data.total);
  if (total !== null && shown !== null && total > shown) return `${shown.toLocaleString("en-US")} of ${plural(total, one, many)}`;
  if (total !== null) return plural(total, one, many);
  if (shown !== null) return plural(shown, one, many);
  return null;
}

function join(...parts: (string | null | undefined | false)[]): string {
  return parts.filter(Boolean).join(", ");
}

function words(value: unknown): string | null {
  const raw = text(value);
  return raw ? raw.replace(/_/g, " ") : null;
}

function breachLine(data: Data): string {
  const classes = strings(data.data_classes);
  return join(
    text(data.title) ?? text(data.name),
    date(data.breach_date) && `breached ${date(data.breach_date)}`,
    num(data.accounts) !== null && plural(num(data.accounts)!, "account"),
    data.exposes_credentials === true ? "credentials exposed" : classes.length ? listed(classes) : null,
  );
}

function aliasLine(data: Data, one: string): string {
  const accounts = num(data.accounts);
  const withCredentials = num(data.credential_accounts);
  return join(
    accounts !== null && plural(accounts, one),
    withCredentials ? `${withCredentials.toLocaleString("en-US")} with credentials exposed` : null,
  );
}

const RULES: Record<string, (data: Data) => string | null> = {
  dns_a: (d) => text(d.address),
  dns_aaaa: (d) => text(d.address),
  a: (d) => text(d.address),
  dns_mx: (d) =>
    d.null_mx === true ? "Null MX: the domain takes no mail" : join(text(d.host), text(d.preference) && `preference ${text(d.preference)}`),
  mx: (d) => join(text(d.host), text(d.priority) && `priority ${text(d.priority)}`),
  dns_ns: (d) => text(d.name_server),
  dns_txt: (d) => text(d.text),
  txt: (d) => text(d.text),
  dns_cname: (d) => text(d.target) ?? text(d.name),
  dns_caa: (d) => join(text(d.tag), text(d.value) ?? text(d.issuer)),
  caa: (d) => text(d.issuer),
  dns_soa: (d) => join(text(d.primary_ns) && `primary ${text(d.primary_ns)}`, text(d.serial) && `serial ${text(d.serial)}`),
  dnssec: (d) => (d.signed === false ? "Not signed" : join("Signed", text(d.algorithm) && `algorithm ${text(d.algorithm)}`)),
  dkim: (d) => join(text(d.selector) && `selector ${text(d.selector)}`, text(d.key_type), d.revoked === true && "key revoked"),
  spf: (d) => text(d.record),
  dmarc: (d) => join(text(d.policy) && `policy ${text(d.policy)}`, strings(d.report_domains).length ? `reports to ${listed(strings(d.report_domains), 2)}` : null),
  rdap_domain: (d) => join(text(d.registrar), date(d.expiration) && `expires ${date(d.expiration)}`),
  rdap_ip: (d) => join(text(d.name), text(d.organization), listed(strings(d.cidrs), 2)),
  certificate: (d) =>
    join(listed(strings(d.names), 2), text(d.issuer) && `issued by ${text(d.issuer)}`, date(d.not_after) && `valid until ${date(d.not_after)}`, d.revoked === true && "revoked"),
  archived_url: (d) => join(text(d.url), date(d.captured_at)),
  crawled_url: (d) => join(text(d.url), date(d.captured_at)),
  internetdb: (d) =>
    join(
      items(d.ports).length ? `ports ${listed(strings(d.ports), 6)}` : null,
      items(d.vulns).length ? plural(items(d.vulns).length, "known CVE") : null,
      strings(d.tags).length ? listed(strings(d.tags)) : null,
    ),
  asn: (d) => join(text(d.asn), text(d.as_name) ?? text(d.name), text(d.prefix)),
  account: (d) => join(text(d.site_name) ?? text(d.site), text(d.url)),
  github_account: (d) => join(text(d.login), text(d.name), num(d.public_repos) !== null && plural(num(d.public_repos)!, "public repo")),
  gitlab_account: (d) => text(d.web_url) ?? text(d.username),
  hackernews_account: (d) => text(d.profile_url) ?? text(d.id),
  gravatar_profile: (d) =>
    join(text(d.display_name) ?? text(d.profile_url), num(d.number_verified_accounts) ? plural(num(d.number_verified_accounts)!, "verified account") : null),
  profile: (d) => join(text(d.display_name) ?? text(d.name) ?? text(d.login), text(d.url) ?? text(d.profile_url)),
  linked_account: (d) => text(d.url),
  proven_identity: (d) => text(d.url),
  passive_subdomains: (d) => join(partOf(d, "host"), text(d.source) && `from ${text(d.source)}`),
  passive_dns: (d) => join(partOf(d, "record"), text(d.source) && `from ${text(d.source)}`),
  urlscan_scans: (d) => partOf(d, "scan"),
  entra_tenant: (d) => text(d.tenant_id) && `tenant ${text(d.tenant_id)}`,
  tranco_rank: (d) => join(num(d.rank) !== null && `rank ${num(d.rank)!.toLocaleString("en-US")}`, num(d.best_rank) !== null && `best ${num(d.best_rank)!.toLocaleString("en-US")}`, date(d.date)),
  ripestat_prefix: (d) => join(text(d.prefix), strings(d.origin_asns).length ? `from ${listed(strings(d.origin_asns), 2)}` : null, d.announced === false && "not announced"),
  tor_relay: (d) => join(text(d.nickname), d.exit === true ? "exit relay" : "relay", d.running === false && "not running"),
  isc_reports: (d) => join(num(d.reports) !== null && plural(num(d.reports)!, "report"), num(d.targets) !== null && plural(num(d.targets)!, "target"), date(d.last_seen) && `last seen ${date(d.last_seen)}`),
  lei_record: (d) => join(text(d.legal_name), text(d.jurisdiction), text(d.lei) && `LEI ${text(d.lei)}`),
  dns_block: (d) => join(text(d.filtered_resolver) ?? text(d.resolver), text(d.meaning)),
  spamhaus_drop: (d) => join(text(d.network), text(d.sblid)),
  spamcop: (d) => text(d.zone) && `listed in ${text(d.zone)}`,
  reverse_dns: (d) => join(text(d.hostname), d.forward_confirmed === true ? "forward confirmed" : d.forward_confirmed === false ? "not forward confirmed" : null),
  lookalike_domain: (d) => join(text(d.domain), words(d.technique)),
  npm_packages: (d) => join(plural(items(d.packages).length, "package"), listed(names(d.packages))),
  rubygems_gems: (d) => join(plural(num(d.total) ?? items(d.gems).length, "gem"), listed(names(d.gems))),
  virustotal: (d) => join(words(d.verdict), num(d.reputation) !== null && `reputation ${num(d.reputation)}`),
  otx_pulses: (d) => join(partOf(d, "pulse"), d.allowlisted === true && "allowlisted"),
  abuseipdb_report: (d) =>
    join(num(d.score) !== null && `confidence of abuse ${num(d.score)}%`, num(d.reports) !== null && plural(num(d.reports)!, "report"), d.allowlisted === true && "allowlisted"),
  greynoise: (d) => join(text(d.classification), text(d.name), d.riot === true && "known benign service"),
  urlhaus_host: (d) => join(partOf(d, "malware URL"), num(d.online) ? `${num(d.online)} online` : null),
  threatfox_iocs: (d) => partOf(d, "indicator"),
  safe_browsing: (d) => listed(strings(d.threats).map((threat) => threat.replace(/_/g, " ").toLowerCase())),
  guessed_subdomain: (d) => join(text(d.host), strings(d.addresses).length ? `resolves to ${listed(strings(d.addresses), 2)}` : null),
  cloud_bucket: (d) => join(text(d.name), words(d.provider), text(d.access) && `${text(d.access)} access`),
  open_ports: (d) => {
    const open = items(d.open).map((item) => {
      if (!item || typeof item !== "object") return text(item) ?? "";
      const port = text((item as Data).port);
      const service = text((item as Data).service);
      return service ? `${port} ${service}` : (port ?? "");
    });
    const exposed = strings(d.exposed);
    return join(
      open.length ? listed(open, 6) : "No open port",
      text(d.address) && `on ${text(d.address)}`,
      exposed.length ? `exposed: ${listed(exposed)}` : null,
    );
  },
  tls_check: (d) => {
    const issues = strings(d.issues);
    return join(issues.length ? listed(issues, 4) : "No issue found", text(d.negotiated));
  },
  waf: (d) => listed(names(d.products)),
  nuclei_match: (d) => {
    const name = text(d.name) ?? text(d.template_id);
    const matcher = text(d.matcher);
    return join(name && matcher ? `${name}: ${matcher}` : name, text(d.matched_at) && `at ${text(d.matched_at)}`);
  },
  leakix_leaks: (d) => join(num(d.count) !== null && plural(num(d.count)!, "leak"), listed([...new Set(names(d.events, "plugin"))], 2) || null),
  leakix_services: (d) => {
    const services = items(d.events).map((item) => {
      const event = (item && typeof item === "object" ? item : {}) as Data;
      return [text(event.port), text(event.software) ?? text(event.protocol)].filter(Boolean).join(" ");
    });
    return join(num(d.count) !== null && plural(num(d.count)!, "service"), listed(services, 4) || null);
  },
  pgp_key: (d) => join(text(d.fingerprint), listed(strings(d.emails), 2) || null, d.revoked === true && "revoked"),
  breach: breachLine,
  service_breach: breachLine,
  domain_breach: (d) => join(text(d.title), num(d.addresses) !== null && plural(num(d.addresses)!, "address", "addresses"), date(d.breach_date)),
  breached_accounts: (d) => aliasLine(d, "address"),
  stealer_log_accounts: (d) => aliasLine(d, "address"),
  stealer_log_customers: (d) => join(num(d.accounts) !== null && plural(num(d.accounts)!, "customer account"), listed(strings(d.email_domains), 2)),
  stealer_log_websites: (d) => join(num(d.count) !== null && plural(num(d.count)!, "website"), listed(strings(d.websites))),
  paste: (d) => join(text(d.site), text(d.title), date(d.date)),
  email_syntax: (d) => (d.valid === false ? `Not valid: ${listed(strings(d.problems)) || "unknown problem"}` : join("Valid format", d.role_account === true && "role account")),
  page_title: (d) => text(d.title),
};

/** Up to three "key: value" pairs, for kinds without a rule. */
export function dataPreview(data: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const [key, value] of Object.entries(data)) {
    if (value === null || value === "" || (Array.isArray(value) && value.length === 0)) continue;
    const shown = Array.isArray(value)
      ? listed(value.map((v) => (typeof v === "object" ? JSON.stringify(v) : String(v))))
      : typeof value === "object"
        ? JSON.stringify(value)
        : String(value);
    parts.push(`${key.replace(/_/g, " ")}: ${shown}`);
    if (parts.length === 3) break;
  }
  return parts.join("; ");
}

/** The readable line for a finding of this kind. */
export function findingSummary(kind: string, data: Record<string, unknown>): string {
  const rule = RULES[kind];
  const line = rule ? rule(data) : null;
  return line || dataPreview(data);
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** The severity a detection reported, such as a nuclei template's. */
export function findingSeverity(data: Record<string, unknown>): Severity | null {
  const raw = text(data.severity)?.toLowerCase();
  return raw && (SEVERITIES as readonly string[]).includes(raw) ? (raw as Severity) : null;
}
