import { Link } from "react-router";

import { PageHeader } from "@/components/layout";
import { OutcomeBar, RunStatus } from "@/components/marks";
import { NewCaseButton } from "@/components/new-case";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { Dashboard } from "@/lib/api";
import { ago, count, day, runTarget } from "@/lib/format";
import { useApi } from "@/lib/use-api";

export function CasesPage() {
  const { data, error, loading, reload } = useApi<Dashboard>("/api/dashboard");

  if (error && !data) return <ErrorState error={error} retry={reload} />;
  if (loading && !data) return <Loading />;
  if (!data) return null;

  const findings = data.totals.findings ?? 0;
  return (
    <>
      <PageHeader
        title="Cases"
        description="Each case keeps its scans, findings and the evidence for them, until its retention period ends."
        actions={<NewCaseButton />}
      />
      <div className="grid gap-6 xl:grid-cols-[1fr_22rem]">
        <section aria-labelledby="case-list" className="grid content-start gap-3">
          <h2 id="case-list" className="sr-only">
            Case list
          </h2>
          {data.cases.length === 0 ? (
            <Empty title="No cases yet" action={<NewCaseButton size="sm" />}>
              Start with a case: give it a name and say why the research is done. Then scan a domain, IP address,
              username or email you are allowed to look into.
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
                <CardDescription>
                  {count(data.cases.length, "case")}, {count(findings, "finding")}
                </CardDescription>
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
                          <span className="font-medium">Run {run.id}</span>
                          <RunStatus status={run.status} />
                        </span>
                        <span className="truncate text-xs text-muted-foreground">
                          {runTarget(run.options) ?? run.case_name ?? `case ${run.case_id}`}, {ago(run.started_at)}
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
