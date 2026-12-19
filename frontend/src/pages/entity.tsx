import { AlertTriangle, ArrowLeft, ArrowRight, ChevronRight, ChevronsDownUp, ChevronsUpDown } from "lucide-react";
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";

import { PageHeader } from "@/components/layout";
import { ConfidenceMark, SeverityMark, TypeSwatch } from "@/components/marks";
import { PivotList } from "@/components/pivot-list";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { EntityDetail } from "@/lib/api";
import { ago, count, day, kindName, middle, typeName, when } from "@/lib/format";
import { findingSeverity, findingSummary, type Severity } from "@/lib/summary";
import { useApi } from "@/lib/use-api";
import { EvidenceLink, KindSelect, kindCounts } from "@/pages/case";

function scalar(value: unknown): string {
  if (value === null || value === undefined) return "none";
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

/** An object as "key value" pairs on one line, such as one open port or one gem. */
function pairs(value: Record<string, unknown>): string {
  return Object.entries(value)
    .filter(([, item]) => item !== null && item !== "" && !(Array.isArray(item) && item.length === 0))
    .map(([key, item]) =>
      `${key.replace(/_/g, " ")} ${Array.isArray(item) ? item.map(scalar).join(", ") : scalar(item)}`,
    )
    .join(", ");
}

const SHOWN_ROWS = 12;

function Value({ value }: { value: unknown }) {
  const [all, setAll] = useState(false);
  if (Array.isArray(value)) {
    if (!value.some((item) => item !== null && typeof item === "object")) return <>{value.map(scalar).join(", ")}</>;
    const rows = all ? value : value.slice(0, SHOWN_ROWS);
    return (
      <span className="grid gap-0.5">
        {rows.map((item, index) => (
          <span key={index}>{item !== null && typeof item === "object" ? pairs(item as Record<string, unknown>) : scalar(item)}</span>
        ))}
        {value.length > SHOWN_ROWS ? (
          <button type="button" className="w-fit font-sans text-xs text-muted-foreground underline hover:text-foreground" onClick={() => setAll(!all)}>
            {all ? "Show fewer" : `Show all ${value.length}`}
          </button>
        ) : null}
      </span>
    );
  }
  if (value !== null && typeof value === "object") {
    return (
      <span className="grid gap-0.5">
        {Object.entries(value as Record<string, unknown>).map(([key, item]) => (
          <span key={key}>
            <span className="text-muted-foreground">{key.replace(/_/g, " ")}</span>{" "}
            {item !== null && typeof item === "object" && !Array.isArray(item)
              ? pairs(item as Record<string, unknown>)
              : Array.isArray(item)
                ? item.map(scalar).join(", ")
                : scalar(item)}
          </span>
        ))}
      </span>
    );
  }
  return <>{scalar(value)}</>;
}

function DataList({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data).filter(
    ([, value]) => value !== null && value !== "" && !(Array.isArray(value) && value.length === 0),
  );
  if (!entries.length) return null;
  return (
    <dl className="grid gap-x-4 gap-y-1.5 text-sm sm:grid-cols-[minmax(8rem,auto)_1fr]">
      {entries.map(([key, value]) => (
        <div key={key} className="contents">
          <dt className="text-muted-foreground">{key.replace(/_/g, " ")}</dt>
          <dd className="min-w-0 font-mono text-[0.8125rem] [overflow-wrap:anywhere]">
            <Value value={value} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

type FindingItem = EntityDetail["findings"][number];

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const CONFIDENCE_RANK: Record<string, number> = { confirmed: 0, likely: 1, weak: 2 };
const CONFIDENCE_ORDER = ["confirmed", "likely", "weak"] as const;

function severityRank(finding: FindingItem): number {
  const severity = findingSeverity(finding.data);
  return severity ? SEVERITY_RANK[severity] : 5;
}

/** Findings of one kind together, in the order the kinds first appear; the most severe and surest first. */
function groupByKind(findings: FindingItem[]): { kind: string; findings: FindingItem[] }[] {
  const groups = new Map<string, FindingItem[]>();
  for (const finding of findings) groups.set(finding.kind, [...(groups.get(finding.kind) ?? []), finding]);
  return [...groups.entries()].map(([kind, members]) => ({
    kind,
    findings: [...members].sort(
      (a, b) =>
        severityRank(a) - severityRank(b) ||
        (CONFIDENCE_RANK[a.confidence] ?? 3) - (CONFIDENCE_RANK[b.confidence] ?? 3),
    ),
  }));
}

/** Findings this many or fewer start open; more start as one line each. */
const OPEN_UP_TO = 6;

function FindingGroups({ findings, caseId }: { findings: FindingItem[]; caseId: number }) {
  const [open, setOpen] = useState(findings.length <= OPEN_UP_TO);
  // Remounting the rows applies "expand all" and "collapse all" to rows the reader toggled.
  const [version, setVersion] = useState(0);
  const groups = groupByKind(findings);
  return (
    <div className="grid gap-3">
      {findings.length > 1 ? (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <span>
            {count(groups.length, "kind")}, grouped
          </span>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setOpen(!open);
              setVersion((v) => v + 1);
            }}
          >
            {open ? <ChevronsDownUp aria-hidden /> : <ChevronsUpDown aria-hidden />}
            {open ? "Collapse all" : "Expand all"}
          </Button>
        </div>
      ) : null}
      {groups.map((group) => {
        const worst = group.findings.map((finding) => findingSeverity(finding.data)).find(Boolean) ?? null;
        const levels = CONFIDENCE_ORDER.map(
          (level) => [level, group.findings.filter((finding) => finding.confidence === level).length] as const,
        ).filter(([, n]) => n > 0);
        return (
          <section
            key={group.kind}
            className="rounded-lg border bg-card text-card-foreground"
            aria-labelledby={`kind-${group.kind}`}
          >
            <header className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b px-4 py-2.5">
              <h3 id={`kind-${group.kind}`} className="text-sm font-bold">
                {kindName(group.kind)}
              </h3>
              <span className="rounded-sm bg-muted px-1.5 text-xs tabular-nums text-muted-foreground">
                {group.findings.length}
              </span>
              {worst ? <SeverityMark value={worst} /> : null}
              <span className="ml-auto flex flex-wrap items-center gap-3">
                {levels.map(([level, n]) => (
                  <span key={level} className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                    <ConfidenceMark value={level} showLabel={false} />
                    <span className="tabular-nums">{n}</span>
                    <span>{level}</span>
                  </span>
                ))}
              </span>
            </header>
            <ul className="divide-y">
              {group.findings.map((finding) => (
                <FindingRow key={`${finding.id}:${version}`} finding={finding} caseId={caseId} open={open} />
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

function FindingRow({ finding, caseId, open }: { finding: FindingItem; caseId: number; open: boolean }) {
  const severity = findingSeverity(finding.data);
  return (
    <li>
      <details open={open} className="group">
        <summary className="flex cursor-pointer list-none items-start gap-2.5 px-4 py-2.5 hover:bg-accent/40 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
          <ChevronRight
            aria-hidden
            className="mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-90 motion-reduce:transition-none"
          />
          <span className="grid min-w-0 flex-1 gap-0.5">
            <span className="text-sm [overflow-wrap:anywhere]">{findingSummary(finding.kind, finding.data)}</span>
            <span className="text-xs text-muted-foreground">
              from {finding.source}, <span title={when(finding.fetched_at)}>{ago(finding.fetched_at)}</span>
              {finding.times_seen > 1 ? (
                <>
                  ; seen by {finding.times_seen} scans, first{" "}
                  <span title={when(finding.first_fetched_at)}>{ago(finding.first_fetched_at)}</span>
                </>
              ) : null}
            </span>
          </span>
          <span className="flex shrink-0 items-center gap-2 pt-0.5">
            {severity ? <SeverityMark value={severity} /> : null}
            <ConfidenceMark value={finding.confidence} />
          </span>
        </summary>
        <div className="grid gap-3 pr-4 pb-4 pl-[2.375rem]">
          <p className="text-sm text-muted-foreground">
            {/[.!?]$/.test(finding.confidence_reason.trim())
              ? finding.confidence_reason.trim()
              : `${finding.confidence_reason.trim()}.`}
            {finding.run_id ? (
              <>
                {" "}
                Found in{" "}
                <Link className="underline hover:text-foreground" to={`/cases/${caseId}/runs/${finding.run_id}`}>
                  run {finding.run_id}
                </Link>
                .
              </>
            ) : null}
          </p>
          <DataList data={finding.data} />
          <p className="text-sm">
            <span className="text-muted-foreground">Evidence: </span>
            <EvidenceLink url={finding.evidence_url} />
          </p>
        </div>
      </details>
    </li>
  );
}

type LinkItem = EntityDetail["links"][number];

function groupLinks(links: LinkItem[]) {
  const groups = new Map<string, { key: string; title: string; direction: string; links: LinkItem[] }>();
  for (const link of links) {
    const key = `${link.direction}:${link.type}`;
    const words = link.type.replace(/_/g, " ");
    const group = groups.get(key) ?? {
      key,
      title: link.direction === "out" ? words : `${words}, from`,
      direction: link.direction,
      links: [],
    };
    // Two findings can record the same link; list the entity once.
    if (!group.links.some((seen) => seen.other.id === link.other.id)) group.links.push(link);
    groups.set(key, group);
  }
  return [...groups.values()];
}

/** The checks of this entity that got no usable answer, each with the run that tried it. */
function Unanswered({ problems, caseId }: { problems: EntityDetail["problems"]; caseId: number }) {
  const shown = problems.slice(0, 6);
  return (
    <span className="grid gap-1 text-left">
      <span>Missing answers are not negative results.</span>
      {shown.map((problem) => (
        <span key={`${problem.source}:${problem.message}`} className="text-xs">
          <span className="font-medium text-foreground">{problem.source}</span> ({problem.outcome},{" "}
          <Link to={`/cases/${caseId}/runs/${problem.run}`} className="underline">
            run {problem.run}
          </Link>
          ): {problem.message}
        </span>
      ))}
      {problems.length > shown.length ? (
        <span className="text-xs">And {problems.length - shown.length} more; each run page lists its own.</span>
      ) : null}
    </span>
  );
}

export function EntityPage() {
  const { caseId, entityId } = useParams();
  const id = Number(caseId);
  const { data, error, loading, reload } = useApi<EntityDetail>(`/api/cases/${id}/entities/${Number(entityId)}`);
  const [params, setParams] = useSearchParams();

  if (error && !data) return <ErrorState error={error} retry={reload} />;
  if (loading && !data) return <Loading />;
  if (!data) return null;

  const entity = data.entity;
  const kinds = kindCounts(data.findings);
  const wanted = params.get("kind");
  const kind = wanted && kinds.some(([name]) => name === wanted) ? wanted : "all";
  const findings = kind === "all" ? data.findings : data.findings.filter((finding) => finding.kind === kind);
  const pickKind = (next: string) =>
    setParams(
      (current) => {
        const updated = new URLSearchParams(current);
        if (next === "all") updated.delete("kind");
        else updated.set("kind", next);
        return updated;
      },
      { replace: true },
    );
  return (
    <>
      <PageHeader
        crumbs={[
          { to: "/", label: "Cases" },
          { to: `/cases/${id}?tab=entities`, label: data.case_name },
        ]}
        here={middle(entity.value, 40)}
        title={<span className="font-mono text-[1.375rem] font-medium break-all">{entity.value}</span>}
        description={
          <p className="flex flex-wrap items-center gap-x-2">
            <TypeSwatch type={entity.type} />
            <span className="text-foreground">{typeName(entity.type)}</span>
            <span>
              first seen {day(entity.first_seen)}, last seen {day(entity.last_seen)}
            </span>
          </p>
        }
      />
      <div className="grid gap-6 xl:grid-cols-[1fr_24rem]">
        <section className="grid content-start gap-3" aria-labelledby="entity-findings">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 id="entity-findings" className="text-base font-bold">
              {kind === "all" ? "" : `${findings.length} of `}
              {count(data.findings.length, "finding")}
              {data.sources.length ? (
                <span className="ml-2 text-sm font-normal text-muted-foreground">from {data.sources.join(", ")}</span>
              ) : null}
            </h2>
            {kinds.length > 1 ? <KindSelect kinds={kinds} value={kind} onChange={pickKind} /> : null}
          </div>
          {data.findings.length === 0 ? (
            data.problems.length ? (
              <Empty title="No findings, but some checks got no answer">
                <Unanswered problems={data.problems} caseId={id} />
              </Empty>
            ) : (
              <Empty title="No findings about this entity">
                No source returned anything about it. If it was reached through a link, it may not have been scanned
                itself: it was outside the case scope or beyond the depth limit.
              </Empty>
            )
          ) : (
            <>
              {data.problems.length ? (
                <Alert variant="note">
                  <AlertTriangle />
                  <AlertTitle>{count(data.problems.length, "check")} got no answer</AlertTitle>
                  <AlertDescription>
                    <Unanswered problems={data.problems} caseId={id} />
                  </AlertDescription>
                </Alert>
              ) : null}
              <FindingGroups key={`${entityId}:${kind}`} findings={findings} caseId={id} />
            </>
          )}
        </section>
        <div className="grid content-start gap-4">
          <Card>
            <CardHeader>
              <div className="grid gap-0.5">
                <CardTitle>Links</CardTitle>
                <CardDescription>Recorded by a finding in this case</CardDescription>
              </div>
            </CardHeader>
            <CardContent>
              {data.links.length === 0 ? (
                <p className="text-sm text-muted-foreground">No links.</p>
              ) : (
                <div className="grid gap-4">
                  {groupLinks(data.links).map((group) => (
                    <section key={group.key} className="grid gap-1" aria-label={group.title}>
                      <h3 className="flex items-center gap-1 text-xs text-muted-foreground">
                        {group.direction === "out" ? (
                          <ArrowRight aria-hidden className="size-3" />
                        ) : (
                          <ArrowLeft aria-hidden className="size-3" />
                        )}
                        {group.title}
                        <span className="tabular-nums">({group.links.length})</span>
                      </h3>
                      <ul className="grid gap-0.5">
                        {group.links.map((link, index) => (
                          <li key={index} className="min-w-0">
                            <Link
                              to={`/cases/${id}/entities/${link.other.id}`}
                              title={link.other.value}
                              className="flex min-w-0 items-center gap-1.5 rounded-sm text-sm hover:underline"
                            >
                              <TypeSwatch type={link.other.type} />
                              <span className="sr-only">{typeName(link.other.type)}</span>
                              <span className="truncate font-mono text-[0.8125rem]">{middle(link.other.value)}</span>
                            </Link>
                          </li>
                        ))}
                      </ul>
                    </section>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
          {data.pivots.length ? (
            <Card>
              <CardHeader>
                <CardTitle>Look it up elsewhere</CardTitle>
              </CardHeader>
              <CardContent>
                <PivotList pivots={data.pivots} note={data.sharing_note} />
              </CardContent>
            </Card>
          ) : null}
        </div>
      </div>
    </>
  );
}
