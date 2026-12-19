import type { ColumnDef } from "@tanstack/react-table";
import { Download, ExternalLink, GitCompareArrows, Radar, TextSearch, Trash2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";

import { DataTable } from "@/components/data-table";
import { EvidenceGraph } from "@/components/evidence-graph";
import { FindingLine } from "@/components/finding-line";
import { PageHeader } from "@/components/layout";
import { ConfidenceMark, EntityLabel, OutcomeBar, OutcomeLabel, RunStatus, TypeSwatch } from "@/components/marks";
import { ScanDialog } from "@/components/scan-dialog";
import { Empty, ErrorState, FormError, Loading, Stale } from "@/components/states";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { post, type CaseDetail, type Confidence, type Entity, type GraphData, type ReportFinding } from "@/lib/api";
import { ago, count, day, duration, kindName, runTarget, safeHref, splitLabel, typeName, when } from "@/lib/format";
import { useSession } from "@/lib/session";
import { findingSummary } from "@/lib/summary";
import { useApi } from "@/lib/use-api";

const TABS = ["graph", "findings", "entities", "links", "sources", "runs"] as const;
type Tab = (typeof TABS)[number];

export function EvidenceLink({ url }: { url: string | null }) {
  const href = safeHref(url);
  if (!href)
    return (
      <span className="text-muted-foreground" title="This source gives no page to open">
        <span aria-hidden>—</span>
        <span className="sr-only">No link</span>
      </span>
    );
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex max-w-[22rem] items-center gap-1 text-primary hover:underline"
      title={href}
    >
      <span className="truncate">{new URL(href).host}</span>
      <ExternalLink aria-hidden className="size-3 shrink-0" />
      <span className="sr-only">(opens the source page)</span>
    </a>
  );
}

function TabCount({ n }: { n: number }) {
  if (!n) return null;
  return (
    <span className="rounded-full bg-foreground/8 px-1.5 text-[0.6875rem] leading-4 text-muted-foreground tabular-nums">
      {n.toLocaleString()}
    </span>
  );
}

function SummaryStrip({ report }: { report: CaseDetail }) {
  const s = report.summary;
  const by = s.findings_by_confidence;
  const incomplete = report.runs.filter((run) => run.status !== "completed").length;
  return (
    <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border sm:grid-cols-4">
      <div className="grid gap-1 bg-card px-4 py-3">
        <dt className="text-sm text-muted-foreground">Findings</dt>
        <dd className="text-lg font-bold tabular-nums">{s.findings.toLocaleString()}</dd>
        <dd className="flex flex-wrap gap-x-3 gap-y-1">
          {(["confirmed", "likely", "weak"] as Confidence[]).map((level) =>
            by[level] ? (
              <span key={level} className="inline-flex items-center gap-1 text-xs">
                <ConfidenceMark value={level} showLabel={false} />
                <span className="tabular-nums">{by[level]}</span>
                <span className="text-muted-foreground">{level}</span>
              </span>
            ) : null,
          )}
        </dd>
      </div>
      <div className="grid gap-1 bg-card px-4 py-3">
        <dt className="text-sm text-muted-foreground">Entities</dt>
        <dd className="text-lg font-bold tabular-nums">{s.entities.toLocaleString()}</dd>
        <dd className="text-xs text-muted-foreground">
          {Object.entries(s.entities_by_type)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 3)
            .map(([type, n]) => `${n} ${typeName(type).toLowerCase()}`)
            .join(", ")}
        </dd>
      </div>
      <div className="grid gap-1 bg-card px-4 py-3">
        <dt className="text-sm text-muted-foreground">Links</dt>
        <dd className="text-lg font-bold tabular-nums">{s.relations.toLocaleString()}</dd>
        <dd className="text-xs text-muted-foreground">
          {s.inferred_relations ? count(s.inferred_relations, "inferred group") : "None inferred"}
        </dd>
      </div>
      <div className="grid gap-1 bg-card px-4 py-3">
        <dt className="text-sm text-muted-foreground">Runs</dt>
        <dd className="text-lg font-bold tabular-nums">{s.runs.toLocaleString()}</dd>
        <dd className="text-xs text-muted-foreground">
          {!s.runs
            ? "Not scanned yet"
            : `${incomplete ? `${incomplete} not complete, ` : ""}${
                s.sources_not_checked ? `${count(s.sources_not_checked, "source")} not fully checked` : "every source answered"
              }`}
        </dd>
      </div>
    </dl>
  );
}

function ExportMenu({ caseId }: { caseId: number }) {
  const base = `/api/cases/${caseId}/report`;
  const items = [
    { href: `${base}?format=html`, label: "Report (HTML)" },
    { href: `${base}?format=json`, label: "Report data (JSON)" },
    { href: `${base}?format=csv&table=findings`, label: "Findings (CSV)" },
    { href: `${base}?format=csv&table=relations`, label: "Links (CSV)" },
    { href: `${base}?format=csv&table=not-checked`, label: "Sources not checked (CSV)" },
  ];
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="outline">
          <Download />
          Export
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuLabel>Download this case</DropdownMenuLabel>
        <DropdownMenuSeparator />
        {items.map((item) => (
          <DropdownMenuItem key={item.href} asChild>
            <a href={item.href} download>
              {item.label}
            </a>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function ExpiredCase({ caseId, until, onExtended }: { caseId: number; until: string; onExtended: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();

  async function extend() {
    setBusy(true);
    setError(undefined);
    try {
      await post(`/api/cases/${caseId}/extend`, { days: 30 });
      onExtended();
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Alert className="mb-4 border-weak/50">
      <AlertTitle>This case's retention period ended on {day(until)}</AlertTitle>
      <AlertDescription>
        <p>
          New scans are refused. Its data stays until you delete the case or run{" "}
          <code className="font-mono text-[0.8125rem]">nos-eye purge --expired</code>.
        </p>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <Button size="sm" variant="outline" onClick={extend} disabled={busy}>
            {busy ? "Extending" : "Keep it 30 more days"}
          </Button>
          <FormError error={error} />
        </div>
      </AlertDescription>
    </Alert>
  );
}

function DeleteCase({ report }: { report: CaseDetail }) {
  const navigate = useNavigate();
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<Error>();
  const [busy, setBusy] = useState(false);
  const name = report.case.name;

  function change(open: boolean) {
    if (open) {
      setTyped("");
      setError(undefined);
    }
  }

  async function remove(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    try {
      await post(`/api/cases/${report.case.id}/delete`, { confirm: true });
      navigate("/");
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog onOpenChange={change}>
      <DialogTrigger asChild>
        <Button variant="ghost" className="text-destructive hover:bg-destructive/10 hover:text-destructive">
          <Trash2 />
          Delete case
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Delete this case?</DialogTitle>
          <DialogDescription>
            Its runs, findings, links and scope are removed from the database. This cannot be undone. Exported reports
            are not affected.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={remove} className="grid gap-4">
          <div className="grid gap-1.5">
            <Label htmlFor="delete-name">
              Type <span className="font-mono text-foreground">{name}</span> to confirm
            </Label>
            <Input id="delete-name" value={typed} onChange={(event) => setTyped(event.target.value)} autoComplete="off" />
          </div>
          <FormError error={error} />
          <DialogFooter>
            <Button type="submit" variant="destructive" disabled={busy || typed.trim() !== name.trim()}>
              Delete case {report.case.id}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** How many findings of each kind, most common first. */
export function kindCounts(findings: { kind: string }[]): [string, number][] {
  const counts = new Map<string, number>();
  for (const finding of findings) counts.set(finding.kind, (counts.get(finding.kind) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || kindName(a[0]).localeCompare(kindName(b[0])));
}

export function KindSelect({
  kinds,
  value,
  onChange,
}: {
  kinds: [string, number][];
  value: string;
  onChange: (kind: string) => void;
}) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger className="h-8 w-56" aria-label="Finding kind">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value="all">Every kind</SelectItem>
        {kinds.map(([kind, n]) => (
          <SelectItem key={kind} value={kind}>
            {kindName(kind)} ({n})
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function FindingsTab({ report }: { report: CaseDetail }) {
  const [level, setLevel] = useState<string>("all");
  const [kind, setKind] = useState<string>("all");
  const caseId = report.case.id;
  const kinds = useMemo(() => kindCounts(report.findings), [report.findings]);
  const rows = useMemo(
    () =>
      report.findings.filter(
        (f) => (level === "all" || f.confidence === level) && (kind === "all" || f.kind === kind),
      ),
    [report.findings, level, kind],
  );
  const columns = useMemo<ColumnDef<ReportFinding, unknown>[]>(
    () => [
      {
        id: "entity",
        header: "Entity",
        accessorFn: (row) => row.entity ?? "",
        cell: ({ row }) => {
          const { type, value } = splitLabel(row.original.entity);
          const id = row.original.entity ? report.entity_ids[row.original.entity] : undefined;
          return <EntityLabel type={type} value={value} to={id ? `/cases/${caseId}/entities/${id}` : undefined} />;
        },
      },
      {
        id: "finding",
        header: "Finding",
        accessorFn: (row) => `${kindName(row.kind)} ${findingSummary(row.kind, row.data)} ${row.source}`,
        cell: ({ row }) => (
          <FindingLine
            className="max-w-[30rem] min-w-[15rem]"
            kind={row.original.kind}
            data={row.original.data}
            source={row.original.source}
          />
        ),
      },
      {
        id: "confidence",
        header: "Confidence",
        accessorFn: (row) => ({ confirmed: 3, likely: 2, weak: 1 })[row.confidence],
        cell: ({ row }) => (
          <div className="grid max-w-[16rem] gap-0.5">
            <ConfidenceMark value={row.original.confidence} />
            <span className="text-xs text-muted-foreground">{row.original.confidence_reason}</span>
          </div>
        ),
      },
      {
        id: "evidence",
        header: "Evidence",
        enableSorting: false,
        cell: ({ row }) => <EvidenceLink url={row.original.evidence_url} />,
      },
      {
        id: "fetched",
        header: "Fetched",
        accessorFn: (row) => row.fetched_at,
        cell: ({ row }) => (
          <span className="whitespace-nowrap text-muted-foreground" title={when(row.original.fetched_at)}>
            {ago(row.original.fetched_at)}
          </span>
        ),
      },
    ],
    [caseId, report.entity_ids],
  );
  return (
    <DataTable
      columns={columns}
      data={rows}
      filterLabel="Filter findings"
      narrowed={level !== "all" || kind !== "all"}
      empty={
        report.runs.length === 0
          ? "No findings yet. Start a scan to collect some."
          : ["blocked", "unknown", "error"].some((name) => (report.outcomes[name] ?? 0) > 0)
            ? "No findings. Some sources did not answer, so this is not a negative result; see Sources."
            : "No source found anything in the scans so far."
      }
      initialSort={[{ id: "confidence", desc: true }]}
      toolbar={
        <>
          <Select value={level} onValueChange={setLevel}>
            <SelectTrigger className="h-8 w-44" aria-label="Confidence">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">Every confidence</SelectItem>
              <SelectItem value="confirmed">Confirmed only</SelectItem>
              <SelectItem value="likely">Likely only</SelectItem>
              <SelectItem value="weak">Weak only</SelectItem>
            </SelectContent>
          </Select>
          {kinds.length > 1 ? <KindSelect kinds={kinds} value={kind} onChange={setKind} /> : null}
        </>
      }
    />
  );
}

/** Load the tab's data again when `stamp` changes: the page above polled and got something new. */
function useReloadOn(stamp: string, reload: () => void) {
  const seen = useRef(stamp);
  useEffect(() => {
    if (seen.current === stamp) return;
    seen.current = stamp;
    reload();
  }, [stamp, reload]);
}

/** Changes when a scan adds findings or entities, and when it ends. */
function dataStamp(report: CaseDetail): string {
  return `${report.summary.findings}:${report.summary.entities}:${report.running_run ?? ""}`;
}

function EntitiesTab({ caseId, stamp }: { caseId: number; stamp: string }) {
  const { data, error, reload } = useApi<{ entities: (Entity & { findings: number })[] }>(`/api/cases/${caseId}/entities`);
  useReloadOn(stamp, reload);
  const columns = useMemo<ColumnDef<Entity & { findings: number }, unknown>[]>(
    () => [
      {
        id: "type",
        header: "Type",
        accessorFn: (row) => row.type,
        cell: ({ row }) => (
          <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
            <TypeSwatch type={row.original.type} />
            {typeName(row.original.type)}
          </span>
        ),
      },
      {
        id: "value",
        header: "Value",
        accessorFn: (row) => row.normalized,
        cell: ({ row }) => (
          <Link to={`/cases/${caseId}/entities/${row.original.id}`} className="font-mono text-[0.8125rem] break-all text-primary hover:underline">
            {row.original.value}
          </Link>
        ),
      },
      { id: "findings", header: "Findings", accessorFn: (row) => row.findings, cell: ({ getValue }) => <span className="tabular-nums">{String(getValue())}</span> },
      { id: "first", header: "First seen", accessorFn: (row) => row.first_seen, cell: ({ row }) => <span className="whitespace-nowrap">{day(row.original.first_seen)}</span> },
      { id: "last", header: "Last seen", accessorFn: (row) => row.last_seen, cell: ({ row }) => <span className="whitespace-nowrap">{day(row.original.last_seen)}</span> },
    ],
    [caseId],
  );
  if (error && !data) return <ErrorState error={error} retry={reload} />;
  if (!data) return <Loading rows={3} />;
  return (
    <DataTable
      columns={columns}
      data={data.entities}
      filterLabel="Filter entities"
      empty="No entities yet."
      initialSort={[{ id: "findings", desc: true }]}
    />
  );
}

function Members({ members, report }: { members: string[]; report: CaseDetail }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1">
      {members.map((member) => {
        const { type, value } = splitLabel(member);
        const id = report.entity_ids[member];
        return (
          <li key={member}>
            <EntityLabel type={type} value={value} to={id ? `/cases/${report.case.id}/entities/${id}` : undefined} />
          </li>
        );
      })}
    </ul>
  );
}

function LinksTab({ report }: { report: CaseDetail }) {
  return (
    <div className="grid gap-6">
      <section className="grid gap-3" aria-labelledby="inferred-title">
        <div className="grid gap-1">
          <h2 id="inferred-title" className="text-base font-bold">
            Inferred groups
          </h2>
          <p className="max-w-[70ch] text-sm text-muted-foreground">
            Entities that share something specific, such as a rare name server or one certificate. A shared detail is a
            lead, not proof that the same party runs them.
          </p>
        </div>
        {report.inferred.length === 0 ? (
          <Empty title="No inferred groups">None of the rules below matched two or more entities in this case.</Empty>
        ) : (
          <ul className="grid gap-3">
            {report.inferred.map((group, index) => (
              <li key={index} className="grid gap-3 rounded-lg border bg-card px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="flex flex-wrap items-center gap-2">
                    <span className="font-bold">{group.rule.replace(/_/g, " ")}</span>
                    <span className="font-mono text-[0.8125rem] break-all text-muted-foreground">{group.via}</span>
                  </p>
                  <ConfidenceMark value={group.confidence} />
                </div>
                <p className="text-sm text-muted-foreground">{group.reason}</p>
                <Members members={group.members} report={report} />
              </li>
            ))}
          </ul>
        )}
      </section>
      {report.excluded.length ? (
        <section className="grid gap-3" aria-labelledby="excluded-title">
          <div className="grid gap-1">
            <h2 id="excluded-title" className="text-base font-bold">
              Shared but not linked
            </h2>
            <p className="max-w-[70ch] text-sm text-muted-foreground">
              These values are shared by many unrelated parties, such as a large hosting provider, so they are not used to
              link entities.
            </p>
          </div>
          <ul className="grid gap-2">
            {report.excluded.map((item, index) => (
              <li key={index} className="grid gap-1 rounded-lg border border-dashed px-5 py-3">
                <p className="flex flex-wrap items-baseline gap-2">
                  <span className="font-medium">{item.rule.replace(/_/g, " ")}</span>
                  <span className="font-mono text-[0.8125rem] break-all">{item.value}</span>
                  <span className="text-xs text-muted-foreground">{count(item.members.length, "entity", "entities")}</span>
                </p>
                <p className="text-sm text-muted-foreground">{item.reason}</p>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      <section className="grid gap-3" aria-labelledby="method-title">
        <h2 id="method-title" className="text-base font-bold">
          How links and confidence are decided
        </h2>
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Rules</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="grid gap-2 text-sm">
                {report.method.rules.map((rule) => (
                  <div key={rule.name} className="grid gap-0.5">
                    <dt className="font-medium">{rule.name.replace(/_/g, " ")}</dt>
                    <dd className="text-muted-foreground">{rule.description}</dd>
                  </div>
                ))}
              </dl>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Confidence</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="grid gap-2 text-sm">
                {Object.entries(report.method.confidence).map(([level, meaning]) => (
                  <div key={level} className="grid gap-0.5">
                    <dt>
                      <ConfidenceMark value={level as Confidence} />
                    </dt>
                    <dd className="text-muted-foreground">{meaning}</dd>
                  </div>
                ))}
              </dl>
              <ul className="mt-4 grid list-disc gap-1 pl-5 text-sm text-muted-foreground">
                {report.method.notes.map((note) => (
                  <li key={note}>{note}</li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </div>
      </section>
    </div>
  );
}

function SourcesTab({ report }: { report: CaseDetail }) {
  return (
    <div className="grid gap-6">
      {report.not_checked.length ? (
        <Alert>
          <AlertTitle>
            {report.not_checked.length === 1 ? "1 source was not fully checked" : `${report.not_checked.length} sources were not fully checked`}
          </AlertTitle>
          <AlertDescription>
            <p>A source that was blocked or failed has not said "not found". Its part of the picture is missing.</p>
            <ul className="mt-2 grid gap-2">
              {report.not_checked.map((item) => (
                <li key={item.name} className="grid gap-0.5">
                  <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <span className="font-medium text-foreground">{item.name}</span>
                    {Object.entries(item.statuses).map(([outcome, n]) => (
                      <span key={outcome} className="inline-flex items-center gap-1 text-xs">
                        <OutcomeLabel outcome={outcome} />
                        <span className="tabular-nums">{n}</span>
                      </span>
                    ))}
                  </span>
                  {item.reasons.length ? (
                    <span className="text-xs break-words">{item.reasons.slice(0, 3).join("; ")}</span>
                  ) : null}
                </li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      ) : null}
      <Card>
        <CardHeader>
          <div className="grid gap-0.5">
            <CardTitle>Every answer in this case</CardTitle>
            <CardDescription>All source calls across all runs</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <OutcomeBar outcomes={report.outcomes} />
        </CardContent>
      </Card>
      <div className="rounded-lg border bg-card">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b text-left text-xs text-muted-foreground">
              <th className="px-3 py-2 font-medium">Source</th>
              <th className="px-3 py-2 font-medium">Calls</th>
              <th className="px-3 py-2 font-medium">Answers</th>
              <th className="px-3 py-2 font-medium">Findings</th>
              <th className="px-3 py-2 font-medium">Commercial use</th>
            </tr>
          </thead>
          <tbody>
            {report.sources.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-3 py-8 text-center text-muted-foreground">
                  No source has been asked yet.
                </td>
              </tr>
            ) : (
              report.sources.map((source) => (
                <tr key={source.name} className="border-b last:border-0">
                  <td className="px-3 py-2 font-medium">
                    {safeHref(source.terms_url) ? (
                      <a href={safeHref(source.terms_url)} target="_blank" rel="noopener noreferrer" className="hover:underline">
                        {source.name}
                      </a>
                    ) : (
                      source.name
                    )}
                  </td>
                  <td className="px-3 py-2 tabular-nums">{source.calls}</td>
                  <td className="px-3 py-2">
                    <span className="flex flex-wrap gap-x-3 gap-y-0.5">
                      {Object.entries(source.outcomes).map(([outcome, n]) => (
                        <span key={outcome} className="inline-flex items-center gap-1 text-xs">
                          <OutcomeLabel outcome={outcome} />
                          <span className="tabular-nums">{n}</span>
                        </span>
                      ))}
                    </span>
                  </td>
                  <td className="px-3 py-2 tabular-nums">{source.findings}</td>
                  <td className="px-3 py-2 text-muted-foreground">{(source.commercial_use ?? "").replace(/_/g, " ")}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function ScopeForm({ caseId, onAdded }: { caseId: number; onAdded: () => void }) {
  const { session } = useSession();
  const [kind, setKind] = useState("domain");
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<Error>();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const value = String(new FormData(form).get("value") ?? "");
    setError(undefined);
    try {
      await post(`/api/cases/${caseId}/scope`, { kind, value, authorized });
      form.reset();
      setAuthorized(false);
      onAdded();
    } catch (reason) {
      setError(reason as Error);
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-3">
      <div className="grid gap-3 sm:grid-cols-[9rem_minmax(0,1fr)]">
        <div className="grid gap-1.5">
          <Label htmlFor="scope-kind">Type</Label>
          <Select value={kind} onValueChange={setKind}>
            <SelectTrigger id="scope-kind">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(session?.scope_kinds ?? ["domain"]).map((name) => (
                <SelectItem key={name} value={name}>
                  {typeName(name)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="scope-value">Value</Label>
          <Input
            id="scope-value"
            name="value"
            required
            className="font-mono"
            autoComplete="off"
            spellCheck={false}
            placeholder="example.com"
          />
        </div>
      </div>
      <Label className="items-start font-normal">
        <Checkbox checked={authorized} onCheckedChange={(value) => setAuthorized(value === true)} className="mt-0.5" />
        I own this value or have permission to assess it
      </Label>
      <FormError error={error} />
      <Button type="submit" variant="outline" className="w-fit">
        Add to scope
      </Button>
    </form>
  );
}

function RunsTab({ report, reload }: { report: CaseDetail; reload: () => void }) {
  const caseId = report.case.id;
  const runs = [...report.runs].reverse();
  return (
    <div className="grid gap-6 xl:grid-cols-[1fr_24rem]">
      <section className="grid content-start gap-3" aria-labelledby="runs-title">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="runs-title" className="text-base font-bold">
            Runs
          </h2>
          {report.runs.length >= 2 ? (
            <Button asChild variant="outline" size="sm">
              <Link to={`/cases/${caseId}/changes`}>
                <GitCompareArrows />
                Compare runs
              </Link>
            </Button>
          ) : null}
        </div>
        {runs.length === 0 ? (
          <Empty title="No runs yet">Each scan is a run. Its findings, errors and timing are kept with it.</Empty>
        ) : (
          <ol className="grid gap-2">
            {runs.map((run) => (
              <li key={run.id}>
                <Link
                  to={`/cases/${caseId}/runs/${run.id}`}
                  className="grid gap-1 rounded-lg border bg-card px-4 py-3 hover:border-primary/50 sm:grid-cols-[1fr_auto] sm:items-center"
                >
                  <span className="grid gap-0.5">
                    <span className="font-medium">
                      Run {run.id}
                      <span className="ml-2 font-mono text-[0.8125rem] text-muted-foreground">{runTarget(run.options) ?? ""}</span>
                    </span>
                    <span className="text-xs text-muted-foreground">
                      {when(run.started_at)}
                      {run.finished_at ? `, took ${duration(run.started_at, run.finished_at)}` : ""}
                      {run.options.deep === true ? ", deep" : ""}
                    </span>
                  </span>
                  <RunStatus status={run.status} />
                </Link>
              </li>
            ))}
          </ol>
        )}
      </section>
      <section className="grid content-start gap-3" aria-labelledby="scope-title">
        <div className="grid gap-1">
          <h2 id="scope-title" className="text-base font-bold">
            Scope
          </h2>
          <p className="text-sm text-muted-foreground">
            Scans follow a discovered domain or host only when it is in the scope, or lies below a scope domain.
            Others are listed but not scanned. IP addresses are followed up to the depth limit. Each scan adds its
            own target here. Authorized entries also allow exposure dorks.
          </p>
        </div>
        {report.scope.length ? (
          <ul className="grid gap-1.5">
            {report.scope.map((entry) => (
              <li key={`${entry.kind}:${entry.value}`} className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-card px-3 py-2">
                <EntityLabel type={entry.kind} value={entry.value} />
                {entry.authorized ? <Badge variant="secondary">authorized</Badge> : null}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-muted-foreground">
            No scope yet. Until there is one, scans check their target and follow only IP addresses.
          </p>
        )}
        <Card>
          <CardContent className="pt-4">
            <ScopeForm caseId={caseId} onAdded={reload} />
          </CardContent>
        </Card>
      </section>
    </div>
  );
}

function GraphTab({
  caseId,
  findings,
  stamp,
  onStarted,
}: {
  caseId: number;
  findings: number;
  stamp: string;
  onStarted: () => void;
}) {
  const { data, error, reload } = useApi<GraphData>(`/api/cases/${caseId}/graph`);
  useReloadOn(stamp, reload);
  if (error && !data) return <ErrorState error={error} retry={reload} />;
  if (!data) return <Loading rows={2} />;
  if (data.nodes.length === 0) {
    return (
      <Empty
        icon={Radar}
        title={findings ? "Nothing to draw yet" : "No findings yet"}
        action={findings ? undefined : <ScanDialog caseId={caseId} onStarted={onStarted} />}
      >
        The graph shows entities and the links between them once a scan has found some. Start with a domain, IP
        address, username or email you are allowed to look into.
      </Empty>
    );
  }
  return <EvidenceGraph data={data} caseId={caseId} />;
}

export function CasePage() {
  const { caseId } = useParams();
  const id = Number(caseId);
  const [params, setParams] = useSearchParams();
  const requested = params.get("tab") as Tab | null;
  const tab: Tab = requested && TABS.includes(requested) ? requested : "graph";
  const startScan = params.get("scan") === "1";
  // While a scan of this case runs, the page refreshes itself so new findings show up.
  const [watching, setWatching] = useState(false);
  const { data: report, error, loading, reload } = useApi<CaseDetail>(
    Number.isInteger(id) ? `/api/cases/${id}` : null,
    watching ? 5000 : undefined,
  );
  useEffect(() => setWatching(Boolean(report?.running_run)), [report?.running_run]);

  useEffect(() => {
    // The scan form has opened by now; a reload should not open it again.
    if (report && startScan) {
      const next = new URLSearchParams(params);
      next.delete("scan");
      setParams(next, { replace: true });
    }
  }, [report, startScan, params, setParams]);

  return (
    <CaseView
      id={id}
      tab={tab}
      startScan={startScan}
      setTab={(value) => setParams(value === "graph" ? {} : { tab: value }, { replace: true })}
      report={report}
      error={error}
      loading={loading}
      reload={reload}
    />
  );
}

function CaseView({
  id,
  tab,
  startScan,
  setTab,
  report,
  error,
  loading,
  reload,
}: {
  id: number;
  tab: Tab;
  startScan: boolean;
  setTab: (tab: string) => void;
  report: CaseDetail | undefined;
  error: Error | undefined;
  loading: boolean;
  reload: () => void;
}) {
  if (!Number.isInteger(id)) return <ErrorState error={new Error("This is not a case address.")} />;
  if (error && !report) return <ErrorState error={error} retry={reload} />;
  if (loading && !report) return <Loading />;
  if (!report) return null;

  const c = report.case;
  const expired = new Date(c.expires_at) <= new Date();
  return (
    <>
      <PageHeader
        crumbs={[{ to: "/", label: "Cases" }]}
        title={c.name}
        description={
          <div className="grid gap-1">
            <p>{c.purpose}</p>
            <p className="text-sm">
              Case {c.id}, opened {day(c.created_at)}, kept until {day(c.expires_at)}
              {expired ? " (retention ended)" : ""}
              {c.authorization_note ? `. Authorization: ${c.authorization_note}` : ""}
            </p>
          </div>
        }
        actions={
          <>
            <ScanDialog caseId={c.id} onStarted={reload} startOpen={startScan && !report.running_run} />
            <Button variant="outline" asChild>
              <Link to={`/dorks?case=${c.id}`}>
                <TextSearch />
                Dorks
              </Link>
            </Button>
            <ExportMenu caseId={c.id} />
            <DeleteCase report={report} />
          </>
        }
      />
      <Stale error={error} />
      {report.running_run ? (
        <Alert className="mb-4 border-primary/40">
          <Radar className="animate-spin text-primary [animation-duration:3s]" />
          <AlertTitle>A scan is running in this case</AlertTitle>
          <AlertDescription>
            <p>
              <Link to={`/cases/${c.id}/runs/${report.running_run}`} className="font-medium text-primary underline">
                Watch run {report.running_run}
              </Link>
              . This page refreshes every few seconds until it ends.
            </p>
          </AlertDescription>
        </Alert>
      ) : null}
      {expired ? <ExpiredCase caseId={c.id} until={c.expires_at} onExtended={reload} /> : null}
      <SummaryStrip report={report} />
      <Tabs
        value={tab}
        onValueChange={setTab}
        className="mt-6"
      >
        <div className="-mx-4 overflow-x-auto px-4 [scrollbar-width:none] [mask-image:linear-gradient(to_right,black_85%,transparent)] sm:mx-0 sm:px-0 sm:[mask-image:none]">
          <TabsList>
            <TabsTrigger value="graph">Graph</TabsTrigger>
            <TabsTrigger value="findings">
              Findings <TabCount n={report.summary.findings} />
            </TabsTrigger>
            <TabsTrigger value="entities">
              Entities <TabCount n={report.summary.entities} />
            </TabsTrigger>
            <TabsTrigger value="links">
              Inferred links <TabCount n={report.inferred.length} />
            </TabsTrigger>
            <TabsTrigger value="sources">
              Sources
              {report.not_checked.length ? (
                <span
                  title={`${count(report.not_checked.length, "source")} not fully checked`}
                  className="rounded-full border border-blocked/60 px-1.5 text-[0.6875rem] leading-4 text-blocked tabular-nums"
                >
                  {report.not_checked.length}
                  <span className="sr-only"> not fully checked</span>
                </span>
              ) : null}
            </TabsTrigger>
            <TabsTrigger value="runs">
              Runs and scope <TabCount n={report.runs.length} />
            </TabsTrigger>
          </TabsList>
        </div>
        <TabsContent value="graph">
          <GraphTab caseId={c.id} findings={report.summary.findings} stamp={dataStamp(report)} onStarted={reload} />
        </TabsContent>
        <TabsContent value="findings">
          <FindingsTab report={report} />
        </TabsContent>
        <TabsContent value="entities">
          <EntitiesTab caseId={c.id} stamp={dataStamp(report)} />
        </TabsContent>
        <TabsContent value="links">
          <LinksTab report={report} />
        </TabsContent>
        <TabsContent value="sources">
          <SourcesTab report={report} />
        </TabsContent>
        <TabsContent value="runs">
          <RunsTab report={report} reload={reload} />
        </TabsContent>
      </Tabs>
    </>
  );
}
