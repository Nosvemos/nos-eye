import { FolderPlus } from "lucide-react";
import { Link } from "react-router";

import { PageHeader } from "@/components/layout";
import { OutcomeBar, RunStatus } from "@/components/marks";
import { NewCaseButton } from "@/components/new-case";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { Dashboard } from "@/lib/api";
import { ago, day, runTarget } from "@/lib/format";
import { useApi } from "@/lib/use-api";

function LastScan({ run }: { run: Dashboard["recent_runs"][number] | undefined }) {
  if (!run) return <p className="text-xs text-muted-foreground">No recent scan</p>;
  const target = runTarget(run.options);
  return (
    <p className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground [&>span]:text-xs">
      <RunStatus status={run.status} />
      <span className="truncate">
        Last scan {ago(run.started_at)}
        {target ? ` of ${target}` : ""}
      </span>
    </p>
  );
}

export function CasesPage() {
  const { data, error, loading, reload } = useApi<Dashboard>("/api/dashboard");

  if (error && !data) return <ErrorState error={error} retry={reload} />;
  if (loading && !data) return <Loading />;
  if (!data) return null;

  const totals: [string, number][] = [
    ["Cases", data.totals.cases ?? data.cases.length],
    ["Findings", data.totals.findings ?? 0],
    ["Entities", data.totals.entities ?? 0],
    ["Runs", data.totals.runs ?? 0],
  ];
  // The list holds the latest runs first, so the first one seen per case is its last scan.
  const lastRun = new Map<number, Dashboard["recent_runs"][number]>();
  for (const run of data.recent_runs) if (!lastRun.has(run.case_id)) lastRun.set(run.case_id, run);
  return (
    <>
      <PageHeader
        title="Cases"
        description="Each case keeps its scans, findings and the evidence for them, until its retention period ends."
        actions={<NewCaseButton />}
      >
        {data.cases.length ? (
          <dl className="mt-1 grid grid-cols-2 overflow-hidden rounded-lg border bg-card sm:grid-cols-4">
            {totals.map(([label, value]) => (
              <div key={label} className="grid gap-0.5 border-b px-4 py-3 odd:border-r sm:border-b-0 sm:border-r sm:last:border-r-0">
                <dt className="text-sm text-muted-foreground">{label}</dt>
                <dd className="text-lg font-bold tabular-nums">{value.toLocaleString()}</dd>
              </div>
            ))}
          </dl>
        ) : null}
      </PageHeader>
      <div className="grid gap-6 xl:grid-cols-[1fr_22rem]">
        <section aria-labelledby="case-list" className="grid content-start gap-3">
          <h2 id="case-list" className="sr-only">
            Case list
          </h2>
          {data.cases.length === 0 ? (
            <Empty icon={FolderPlus} title="No cases yet" action={<NewCaseButton size="sm" />}>
              <ol className="grid list-decimal gap-1 pl-5">
                <li>Create a case: give it a name and say why the research is done.</li>
                <li>Scan a domain, IP address, username or email you are allowed to look into.</li>
                <li>Review the findings, each with the source and evidence behind it.</li>
              </ol>
            </Empty>
          ) : (
            <ul className="grid gap-2">
              {data.cases.map((item) => (
                <li key={item.id}>
                  <Link
                    to={`/cases/${item.id}`}
                    className="group grid gap-2 rounded-lg border bg-card px-5 py-4 transition-colors hover:border-primary/50 sm:grid-cols-[1fr_auto] sm:items-center"
                  >
                    <div className="grid min-w-0 gap-0.5">
                      <p className="flex flex-wrap items-center gap-2">
                        <span className="font-bold group-hover:underline">{item.name}</span>
                        <span className="text-sm text-muted-foreground tabular-nums">case {item.id}</span>
                        {item.expired ? <Badge variant="destructive">retention ended</Badge> : null}
                      </p>
                      <p className="line-clamp-1 text-sm text-muted-foreground">{item.purpose}</p>
                      <LastScan run={lastRun.get(item.id)} />
                    </div>
                    <dl className="flex gap-6 text-sm sm:justify-end">
                      <div className="grid sm:text-right">
                        <dt className="text-muted-foreground">Findings</dt>
                        <dd className="font-bold tabular-nums">{item.findings.toLocaleString()}</dd>
                      </div>
                      <div className="grid sm:text-right">
                        <dt className="text-muted-foreground">Kept until</dt>
                        <dd className="tabular-nums">{day(item.expires_at)}</dd>
                      </div>
                    </dl>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>
        <div className="grid content-start gap-4">
          <Card>
            <CardHeader>
              <div className="grid gap-0.5">
                <CardTitle>Source answers</CardTitle>
                <CardDescription>Every source call in the last 7 days</CardDescription>
              </div>
            </CardHeader>
            <CardContent>
              <OutcomeBar outcomes={data.outcomes} />
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <div className="grid gap-0.5">
                <CardTitle>Recent runs</CardTitle>
                <CardDescription>The latest scans in every case</CardDescription>
              </div>
            </CardHeader>
            <CardContent>
              {data.recent_runs.length === 0 ? (
                <p className="text-sm text-muted-foreground">No scans yet.</p>
              ) : (
                <ol className="grid gap-1">
                  {data.recent_runs.map((run) => (
                    <li key={run.id}>
                      <Link
                        to={`/cases/${run.case_id}/runs/${run.id}`}
                        className="-mx-2 grid gap-0.5 rounded-md px-2 py-1.5 hover:bg-accent"
                      >
                        <span className="flex items-center justify-between gap-2 text-sm">
                          <span className="min-w-0 truncate font-medium">{run.case_name ?? `Case ${run.case_id}`}</span>
                          <RunStatus status={run.status} />
                        </span>
                        <span className="truncate text-xs text-muted-foreground">
                          Run {run.id}
                          {runTarget(run.options) ? `, ${runTarget(run.options)}` : ""}, {ago(run.started_at)}
                        </span>
                      </Link>
                    </li>
                  ))}
                </ol>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </>
  );
}
