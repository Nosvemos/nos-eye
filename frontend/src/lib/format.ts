const dateTime = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});
const dateOnly = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric" });
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

export function when(value: string | null | undefined): string {
  if (!value) return "not yet";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : dateTime.format(date);
}

export function day(value: string | null | undefined): string {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : dateOnly.format(date);
}

export function ago(value: string | null | undefined): string {
  if (!value) return "";
  const seconds = (new Date(value).getTime() - Date.now()) / 1000;
  const steps: [Intl.RelativeTimeFormatUnit, number][] = [
    ["year", 31536000],
    ["month", 2592000],
    ["day", 86400],
    ["hour", 3600],
    ["minute", 60],
  ];
  for (const [unit, size] of steps) {
    if (Math.abs(seconds) >= size) return relative.format(Math.round(seconds / size), unit);
  }
  return "just now";
}

export function duration(start: string, end: string | null): string {
  const ms = (end ? new Date(end).getTime() : Date.now()) - new Date(start).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ${s % 60}s` : `${Math.floor(m / 60)}h ${m % 60}m`;
}

export function count(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

/** "type:value" labels as the report writes them. */
export function splitLabel(label: string | null | undefined): { type: string; value: string } {
  if (!label) return { type: "", value: "" };
  const at = label.indexOf(":");
  return at < 0 ? { type: "", value: label } : { type: label.slice(0, at), value: label.slice(at + 1) };
}

export const TYPE_NAMES: Record<string, string> = {
  domain: "Domain",
  host: "Host",
  ip: "IP address",
  email: "Email",
  username: "Username",
  account: "Account",
  url: "URL",
  asn: "Network (ASN)",
  certificate: "Certificate",
  organization: "Organization",
};

export function typeName(type: string): string {
  return TYPE_NAMES[type] ?? type.replace(/_/g, " ");
}

export const OUTCOME_NAMES: Record<string, string> = {
  found: "found",
  not_found: "not found",
  blocked: "blocked",
  unknown: "unknown",
  error: "error",
  skipped: "skipped",
};

export function safeHref(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : undefined;
  } catch {
    return undefined;
  }
}

export function runTarget(options: Record<string, unknown>): string | null {
  const kind = typeof options.kind === "string" ? options.kind : null;
  const value = typeof options.target === "string" ? options.target : null;
  return value ? `${kind ?? "scan"} ${value}` : null;
}

/** Long values, such as certificate fingerprints, cut in the middle so both ends stay. */
export function middle(text: string, max = 32): string {
  if (text.length <= max) return text;
  const half = Math.floor((max - 1) / 2);
  return `${text.slice(0, half)}…${text.slice(-half)}`;
}

const KIND_NAMES: Record<string, string> = {
  dns_a: "DNS A record",
  dns_aaaa: "DNS AAAA record",
  dns_mx: "Mail server (MX)",
  dns_ns: "Name server (NS)",
  dns_txt: "DNS TXT record",
  dns_cname: "DNS CNAME record",
  dns_caa: "CAA record",
  dns_soa: "SOA record",
  dns_srv: "SRV record",
  a: "DNS A record",
  mx: "Mail server (MX)",
  txt: "DNS TXT record",
  caa: "CAA record",
  spf: "SPF policy",
  dmarc: "DMARC policy",
  rdap_domain: "Domain registration",
  rdap_ip: "IP registration",
  certificate: "TLS certificate",
  archived_url: "Archived page",
  crawled_url: "Crawled page",
  internetdb: "Public scan record",
  asn: "Network (ASN)",
  account: "Account",
  github_account: "GitHub account",
  gitlab_account: "GitLab account",
  hackernews_account: "Hacker News account",
  gravatar_profile: "Gravatar profile",
  profile: "Public profile",
  passive_subdomains: "Subdomains from a passive source",
  passive_dns: "Passive DNS records",
  urlscan_scans: "urlscan.io scans",
  entra_tenant: "Microsoft Entra tenant",
  tranco_rank: "Tranco rank",
  ripestat_prefix: "Announced prefix (RIPEstat)",
  tor_relay: "Tor relay",
  isc_reports: "DShield attack reports",
  lei_record: "LEI record",
  dns_block: "Blocked by a filtering resolver",
  spamhaus_dbl: "Spamhaus DBL listing",
  spamhaus_zen: "Spamhaus ZEN listing",
  spamcop: "SpamCop listing",
  reverse_dns: "Reverse DNS name",
  lookalike_domain: "Lookalike domain",
  npm_packages: "npm packages",
  rubygems_gems: "RubyGems gems",
  spamhaus_drop: "Spamhaus DROP listing",
  virustotal: "VirusTotal verdict",
  otx_pulses: "OTX pulses",
  abuseipdb_report: "AbuseIPDB reports",
  greynoise: "GreyNoise classification",
  urlhaus_host: "URLhaus malware URLs",
  threatfox_iocs: "ThreatFox indicators",
  safe_browsing: "Google Safe Browsing listing",
  guessed_subdomain: "Guessed subdomain",
  cloud_bucket: "Cloud storage bucket",
  open_ports: "Open ports",
  tls_check: "TLS check",
  waf: "WAF or CDN",
  nuclei_match: "nuclei detection",
  leakix_leaks: "LeakIX leaks",
  leakix_services: "LeakIX services",
  linked_account: "Linked account",
  proven_identity: "Proven identity",
  pgp_key: "PGP key",
  breach: "Breach listing",
  service_breach: "Breach of the service",
  breached_accounts: "Addresses in breaches",
  stealer_log_accounts: "Addresses in stealer logs",
  domain_breach: "Breach with addresses on the domain",
  stealer_log_customers: "Customer accounts in stealer logs",
  stealer_log_websites: "Websites in stealer logs",
  paste: "Paste with the address",
  email_syntax: "Email format",
  search_result: "Search result",
  domain: "Domain",
};

/** A finding kind, such as "dns_mx", as people say it. */
export function kindName(kind: string): string {
  const known = KIND_NAMES[kind];
  if (known) return known;
  const text = kind.replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}
