import { ArrowLeft, ArrowRight } from "lucide-react";
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";

import { PageHeader } from "@/components/layout";
import { ConfidenceMark, SeverityMark, TypeSwatch } from "@/components/marks";
import { PivotList } from "@/components/pivot-list";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { EntityDetail } from "@/lib/api";
import { ago, count, day, kindName, middle, typeName, when } from "@/lib/format";
import { findingSeverity, findingSummary } from "@/lib/summary";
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
                <span className="grid gap-1 text-left">
                  <span>Missing answers are not negative results.</span>
                  {data.problems.slice(0, 6).map((problem) => (
                    <span key={`${problem.source}:${problem.message}`} className="text-xs">
                      <span className="font-medium text-foreground">{problem.source}</span> ({problem.outcome}):{" "}
                      {problem.message}
                    </span>
                  ))}
                </span>
              </Empty>
            ) : (
              <Empty title="No findings about this entity">
                No source returned anything about it. If it was reached through a link, it may not have been scanned
                itself: it was outside the case scope or beyond the depth limit.
              </Empty>
            )
          ) : (
            <ul className="grid gap-3">
              {findings.map((finding) => (
                <li key={finding.id}>
                  <Card>
                    <CardHeader>
                      <div className="grid gap-0.5">
                        <CardTitle className="flex flex-wrap items-center gap-2">
                          {kindName(finding.kind)}
                          {findingSeverity(finding.data) ? <SeverityMark value={findingSeverity(finding.data)!} /> : null}
                        </CardTitle>
                        <p className="text-sm [overflow-wrap:anywhere]">{findingSummary(finding.kind, finding.data)}</p>
                        <CardDescription>
                          from {finding.source}, fetched <span title={when(finding.fetched_at)}>{ago(finding.fetched_at)}</span>
                          {finding.run_id ? (
                            <>
                              {" "}
                              in{" "}
                              <Link className="underline hover:text-foreground" to={`/cases/${id}/runs/${finding.run_id}`}>
                                run {finding.run_id}
                              </Link>
                            </>
                          ) : null}
                        </CardDescription>
                      </div>
                      <ConfidenceMark value={finding.confidence} />
                    </CardHeader>
                    <CardContent className="grid gap-3">
                      <p className="text-sm text-muted-foreground">{finding.confidence_reason}</p>
                      <DataList data={finding.data} />
                      <p className="text-sm">
                        <span className="text-muted-foreground">Evidence: </span>
                        <EvidenceLink url={finding.evidence_url} />
                      </p>
                    </CardContent>
                  </Card>
                </li>
              ))}
            </ul>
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
