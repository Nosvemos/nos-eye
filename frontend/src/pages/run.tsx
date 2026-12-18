import { Radar } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link, useParams } from "react-router";

import { PageHeader } from "@/components/layout";
import { ConfidenceMark, EntityLabel, OutcomeBar, OutcomeLabel, RunStatus } from "@/components/marks";
import { ErrorState, Loading } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { RunProgress } from "@/lib/api";
import { ago, duration, runTarget, splitLabel, when } from "@/lib/format";
import { useSession } from "@/lib/session";
import { useApi } from "@/lib/use-api";
import { EvidenceLink } from "@/pages/case";

export function RunPage() {
  const { caseId, runId } = useParams();
  const path = `/api/cases/${Number(caseId)}/runs/${Number(runId)}`;
  const first = useApi<RunProgress>(path);
  const running = first.data?.running ?? true;
  // Poll only while the run is still going.
  const live = useApi<RunProgress>(running ? path : null, running ? 1500 : undefined);
  const data = live.data ?? first.data;
  const { refresh } = useSession();
  const was = useRef<boolean | undefined>(undefined);

  useEffect(() => {
    if (was.current && data && !data.running) {
      refresh();
      first.reload();
    }
    was.current = data?.running;
  }, [data, refresh, first]);

  if (first.error && !data) return <ErrorState error={first.error} retry={first.reload} />;
  if (!data) return <Loading />;

  const run = data.run;
  const target = runTarget(run.options);
  return (
    <>
      <PageHeader
        back={{ to: `/cases/${run.case_id}`, label: "Back to the case" }}
        title={
          <span className="flex flex-wrap items-center gap-3">
            Run {run.id}
            <RunStatus status={run.status} />
          </span>
        }
        description={
          <p>
            {target ? <span className="font-mono text-[0.875rem] text-foreground">{target}</span> : null}
            {target ? ", " : ""}started {when(run.started_at)}
            {run.finished_at ? `, took ${duration(run.started_at, run.finished_at)}` : `, running for ${duration(run.started_at, null)}`}
          </p>
        }
        actions={
          !data.running ? (
            <Button asChild>
              <Link to={`/cases/${run.case_id}?tab=findings`}>See the findings</Link>
            </Button>
          ) : null
        }
      />
      {data.running ? (
        <div className="mb-6 flex items-center gap-3 rounded-lg border border-primary/30 bg-primary/5 px-4 py-3" role="status">
          <Radar aria-hidden className="size-5 animate-spin text-primary [animation-duration:3s]" />
          <p className="text-sm">
            Scanning. Results are stored as they arrive, so leaving this page does not stop the scan.
          </p>
        </div>
      ) : run.status === "partial" ? (
        <p className="mb-6 rounded-lg border border-weak/40 bg-weak/5 px-4 py-3 text-sm">
          The run finished, but some sources could not be checked. Their answers are missing, not negative.
        </p>
      ) : null}
      <div className="grid gap-6 xl:grid-cols-[1fr_24rem]">
        <div className="grid content-start gap-6">
          <dl className="grid grid-cols-3 gap-px overflow-hidden rounded-lg border bg-border">
            {[
              ["Findings", data.finding_count],
              ["Source calls", data.calls],
              ["Sources", data.sources],
            ].map(([label, value]) => (
              <div key={label} className="grid gap-0.5 bg-card px-4 py-3">
                <dt className="text-sm text-muted-foreground">{label}</dt>
                <dd className="text-lg font-bold tabular-nums">{Number(value).toLocaleString()}</dd>
              </div>
            ))}
          </dl>
          <Card>
            <CardHeader>
              <div className="grid gap-0.5">
                <CardTitle>Latest findings</CardTitle>
                <CardDescription>The newest {data.findings.length} of {data.finding_count}</CardDescription>
              </div>
            </CardHeader>
            <CardContent>
              {data.findings.length === 0 ? (
                <p className="text-sm text-muted-foreground">Nothing found yet.</p>
              ) : (
                <ul className="grid divide-y" aria-live="polite">
                  {data.findings.map((finding) => {
                    const { type, value } = splitLabel(finding.entity);
                    return (
                      <li key={finding.id} className="grid gap-1 py-2 sm:grid-cols-[1fr_auto] sm:items-center sm:gap-4">
                        <span className="grid min-w-0 gap-0.5">
                          <EntityLabel type={type} value={value} />
                          <span className="text-xs text-muted-foreground">
                            {finding.kind.replace(/_/g, " ")} from {finding.source}, {ago(finding.fetched_at)}
                          </span>
                        </span>
                        <span className="flex items-center gap-4">
                          <ConfidenceMark value={finding.confidence} reason={finding.confidence_reason} />
                          <EvidenceLink url={finding.evidence_url} />
                        </span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </CardContent>
          </Card>
        </div>
        <div className="grid content-start gap-4">
          <Card>
            <CardHeader>
              <CardTitle>Source answers</CardTitle>
            </CardHeader>
            <CardContent>
              <OutcomeBar outcomes={data.outcomes} />
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <div className="grid gap-0.5">
                <CardTitle>Problems and notes</CardTitle>
                <CardDescription>Blocked, failed and skipped checks, newest last</CardDescription>
              </div>
            </CardHeader>
            <CardContent>
              {data.messages.length === 0 ? (
                <p className="text-sm text-muted-foreground">None so far.</p>
              ) : (
                <ul className="grid max-h-[28rem] gap-2 overflow-y-auto pr-1 text-sm">
                  {data.messages.map((message) => (
                    <li key={message.id} className="grid gap-0.5">
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">{message.source}</span>
                        <span className="text-xs">
                          <OutcomeLabel outcome={message.outcome} />
                        </span>
                      </span>
                      <span className="text-xs break-words text-muted-foreground">{message.message}</span>
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </>
  );
}
