// The JSON API that `nos-eye web` serves. Every change sends the page's CSRF
// token in a header and a JSON body; the server refuses anything else.

export type Confidence = "confirmed" | "likely" | "weak";
export type Outcome = "found" | "not_found" | "blocked" | "unknown" | "error" | "skipped";
export type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

export interface Case {
  id: number;
  name: string;
  purpose: string;
  authorization_note: string | null;
  created_at: string;
  expires_at: string;
}

export interface Run {
  id: number;
  case_id: number;
  started_at: string;
  finished_at: string | null;
  options: Record<string, Json>;
  status: string;
  /** What the run ended with: limits reached, requests used, and why it failed. */
  summary?: RunSummary;
}

export interface RunSummary {
  requests_used?: number;
  request_limit_reached?: boolean;
  limits_reached?: string[];
  entities_seen?: number;
  out_of_scope?: number;
  beyond_depth?: number;
  dropped_entities?: number;
  internal_errors?: number;
  error?: string;
}

export interface Entity {
  id: number;
  case_id: number;
  type: string;
  value: string;
  normalized: string;
  first_seen: string;
  last_seen: string;
}

export interface Finding {
  id: number;
  case_id: number;
  entity_id: number;
  run_id: number | null;
  source: string;
  kind: string;
  data: Record<string, Json>;
  evidence_url: string | null;
  fetched_at: string;
  confidence: Confidence;
  confidence_reason: string;
  expires_at: string | null;
}

export interface Session {
  version: string;
  busy: { case: number; run: number } | null;
  scan_kinds: string[];
  scope_kinds: string[];
  pivot_kinds: string[];
  defaults: {
    depth: number;
    max_depth: number;
    max_requests: number;
    max_entities: number;
    deep_max_entities: number;
    username_concurrency: number;
    max_username_concurrency: number;
    retention_days: number;
  };
}

export interface Dork {
  id: string;
  title: string;
  category: string;
  requires: string[];
  query: string;
  scope: "any" | "authorized";
  why: string;
}

export interface SearchApi {
  name: string;
  key_env: string | null;
  has_key: boolean;
  results_storable: boolean;
  storage_note: string;
}

export interface DorkCatalog {
  kinds: string[];
  categories: string[];
  dorks: Dork[];
  engines: string[];
  providers: SearchApi[];
  max_requests: number;
}

export interface DorkAnswerItem {
  id: string;
  title: string;
  category: string;
  scope: "any" | "authorized";
  why: string;
  query: string | null;
  outcome: Outcome | null;
  reason: string | null;
  links: Record<string, string>;
  result_count: number;
  results: { title: string; url: string; snippet: string }[];
}

export interface DorkAnswer {
  mode: "links" | "api";
  target: string;
  provider: string | null;
  results_withheld: string | null;
  dorks: DorkAnswerItem[];
  run: number | null;
  saved: number;
  storage_note: string | null;
  counts: { total: number; ready: number; skipped: number; not_authorized: number };
  files: { json: string; html: string };
}

export interface Dashboard {
  cases: (Case & { findings: number; expired: boolean; last_run: Run | null })[];
  totals: Record<string, number>;
  recent_runs: (Run & { case_name: string | null })[];
  outcomes: Record<string, number>;
}

export interface ReportFinding {
  id: number;
  entity: string | null;
  entity_type: string | null;
  run: number | null;
  source: string;
  kind: string;
  fetched_at: string;
  confidence: Confidence;
  confidence_reason: string;
  evidence_url: string | null;
  data: Record<string, Json>;
}

export interface ReportSource {
  name: string;
  calls: number;
  outcomes: Record<string, number>;
  findings: number;
  terms_url: string | null;
  commercial_use: string | null;
}

export interface NotChecked {
  name: string;
  statuses: Record<string, number>;
  failed_calls: number;
  calls: number;
  reasons: string[];
}

export interface Inferred {
  rule: string;
  members: string[];
  via: string;
  confidence: Confidence;
  reason: string;
  evidence: number[];
}

export interface Excluded {
  rule: string;
  value: string;
  members: string[];
  reason: string;
}

export interface CaseDetail {
  generated_at: string;
  tool: string;
  case: Case;
  summary: {
    runs: number;
    entities: number;
    findings: number;
    relations: number;
    inferred_relations: number;
    sources: number;
    sources_not_checked: number;
    incomplete_runs: boolean;
    findings_by_confidence: Record<string, number>;
    entities_by_type: Record<string, number>;
  };
  runs: { id: number; status: string; started_at: string; finished_at: string | null; options: Record<string, Json> }[];
  findings: ReportFinding[];
  relations: { from: string | null; to: string | null; type: string; finding: number }[];
  inferred: Inferred[];
  excluded: Excluded[];
  sources: ReportSource[];
  not_checked: NotChecked[];
  method: { notes: string[]; rules: { name: string; description: string }[]; confidence: Record<string, string> };
  scope: { case_id: number; kind: string; value: string; authorized: boolean }[];
  outcomes: Record<string, number>;
  entity_ids: Record<string, number>;
  running_run: number | null;
}

export interface RunProgress {
  run: Run;
  case_name: string;
  running: boolean;
  /** This server is running the scan now; false for a CLI scan or one a stopped server left. */
  live: boolean;
  calls: number;
  sources: number;
  outcomes: Record<string, number>;
  messages: { id: number; source: string; entity: string; outcome: Outcome; message: string; at: string }[];
  finding_count: number;
  findings: (Finding & { entity: string | null })[];
}

export interface RunInfo {
  id: number;
  kind: string;
  target: string;
  status: string;
  started_at: string;
  finished_at: string | null;
}

export interface ChangeItem {
  id: number;
  entity: string;
  source: string;
  kind: string;
  data: Record<string, Json>;
  confidence: Confidence;
  evidence_url: string | null;
  why?: string;
}

export interface Changes {
  case: number;
  case_name: string;
  from: RunInfo;
  to: RunInfo;
  summary: { added: number; gone: number; not_rechecked: number; unchanged: number; confidence_changed: number };
  added: ChangeItem[];
  gone: ChangeItem[];
  not_rechecked: ChangeItem[];
  confidence_changed: { entity: string; source: string; kind: string; data: Record<string, Json>; from: Confidence; to: Confidence }[];
  unchanged: number;
  sources: Record<string, { from: Record<string, number>; to: Record<string, number> }>;
  runs: Run[];
}

export interface Pivot {
  name: string;
  category: string;
  url: string;
}

export interface EntityDetail {
  entity: Entity;
  case_name: string;
  /** Each finding once: the newest copy, with how many scans saw it and when the first did. */
  findings: (Finding & { times_seen: number; first_fetched_at: string })[];
  links: { direction: "out" | "in"; type: string; other: Entity; finding: number }[];
  pivots: Pivot[];
  sources: string[];
  /** Checks of this entity that got no usable answer. */
  problems: { source: string; outcome: Outcome; message: string; run: number }[];
  sharing_note: string;
}

export interface GraphData {
  nodes: { id: string; type: string; value: string; x: number; y: number; entity: number | null }[];
  edges: { from: string; to: string; type: string; inferred: boolean }[];
  dropped: number;
  legend: { type: string; color: string }[];
}

export interface SearchResult {
  query: string;
  entities: Entity[];
  findings: (Finding & { entity: string | null })[];
  cases: Record<string, string>;
  truncated?: boolean;
  limit?: number;
}

export interface SourceRow {
  name: string;
  kind: "scan" | "search";
  accepts: string[];
  status: string;
  needs_authorization?: boolean;
  key: { env: string | null; required: boolean; set: boolean };
  rate: string;
  storage: string;
  commercial_use: string;
  terms_url: string | null;
  terms_checked_on: string | null;
  recent: Record<string, number>;
}

export interface Sources {
  rows: SourceRow[];
  sites: { total: number; verified: number; unverified: number; failed: number; recent: Record<string, number> };
  days: number;
}

export interface SiteRow {
  id: string;
  name: string;
  category: string;
  state: "verified" | "unverified" | "failed";
  checked_at: string | null;
  note: string | null;
  recent: Record<string, number>;
}

export interface SiteList {
  sites: SiteRow[];
  days: number;
}

export class ApiError extends Error {
  readonly status: number;
  readonly title: string;
  readonly body: Record<string, Json>;

  constructor(status: number, title: string, message: string, body: Record<string, Json>) {
    super(message);
    this.status = status;
    this.title = title;
    this.body = body;
  }
}

function meta(name: string): string {
  return document.querySelector<HTMLMetaElement>(`meta[name="${name}"]`)?.content ?? "";
}

async function parse<T>(response: Response): Promise<T> {
  const type = response.headers.get("content-type") ?? "";
  const body: unknown = type.includes("application/json") ? await response.json() : { message: await response.text() };
  if (!response.ok) {
    const fields = (body ?? {}) as Record<string, Json>;
    throw new ApiError(
      response.status,
      typeof fields.error === "string" ? fields.error : "Request failed",
      typeof fields.message === "string" ? fields.message : `The server answered ${response.status}.`,
      fields,
    );
  }
  return body as T;
}

export async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, { headers: { Accept: "application/json" }, signal, credentials: "same-origin" });
  return parse<T>(response);
}

export async function post<T>(path: string, data: Record<string, Json>): Promise<T> {
  const response = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-CSRF-Token": meta("nos-eye-csrf"),
    },
    body: JSON.stringify(data),
  });
  return parse<T>(response);
}

export function query(params: Record<string, string | number | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== null && value !== undefined && value !== "") search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

export function pageNonce(): string {
  return meta("nos-eye-nonce");
}
