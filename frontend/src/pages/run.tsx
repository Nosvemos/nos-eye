import { Radar } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { Link, useParams } from "react-router";

import { FindingLine } from "@/components/finding-line";
import { PageHeader } from "@/components/layout";
import { ConfidenceMark, EntityLabel, OutcomeBar, OutcomeLabel, RunStatus } from "@/components/marks";
import { ErrorState, Loading, Stale } from "@/components/states";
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
  // Poll until the run says it is no longer running; its last answer is final.
  const [poll, setPoll] = useState(true);
  const { data, error, reload } = useApi<RunProgress>(path, poll ? 1500 : undefined);
  const { refresh } = useSession();

  useEffect(() => setPoll(true), [path]);
  useEffect(() => {
    if (poll && data && !data.running) {
      setPoll(false);
      refresh();
    }
  }, [data, poll, refresh]);

  if (error && !data) return <ErrorState error={error} retry={reload} />;
  if (!data) return <Loading />;

  const run = data.run;
  const target = runTarget(run.options);
  return (
    <>
      <PageHeader
        crumbs={[
          { to: "/", label: "Cases" },
          { to: `/cases/${run.case_id}?tab=runs`, label: data.case_name },
        ]}
        here={`Run ${run.id}`}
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
      <Stale error={error} />
      <RunBanner run={run} running={data.running} live={data.live} outcomes={data.outcomes} />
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
                <p className="text-sm text-muted-foreground">
                  {data.running
                    ? "Nothing found yet."
                    : unanswered(data.outcomes) > 0
                      ? "No findings, but some sources did not answer, so this is not a negative result."
                      : "No source found anything for this target."}
                </p>
              ) : (
                <ul className="grid divide-y" aria-live="polite">
                  {data.findings.map((finding) => {
                    const { type, value } = splitLabel(finding.entity);
                    return (
                      <li key={finding.id} className="grid gap-1 py-2 sm:grid-cols-[1fr_auto] sm:items-center sm:gap-4">
                        <span className="grid min-w-0 gap-0.5">
                          <EntityLabel type={type} value={value} />
                          <FindingLine
                            className="text-sm"
                            kind={finding.kind}
                            data={finding.data}
                            source={finding.source}
                            after={ago(finding.fetched_at)}
                          />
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
                        <span className="min-w-0 truncate font-mono text-xs text-muted-foreground" title={message.entity}>
                          {message.entity}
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

const NOT_ANSWERED = ["blocked", "unknown", "error"];

function unanswered(outcomes: Record<string, number>) {
  return NOT_ANSWERED.reduce((sum, name) => sum + (outcomes[name] ?? 0), 0);
}

const LIMIT_NAMES: Record<string, string> = {
  depth: "the depth limit stopped it from following some links",
  max_entities: "it reached the entity limit",
  max_requests: "it used up its request limit",
};

function Banner({ tone, children }: { tone: "info" | "warn" | "bad"; children: ReactNode }) {
  const style = {
    info: "border-primary/30 bg-primary/5",
    warn: "border-weak/40 bg-weak/5",
    bad: "border-destructive/40 bg-destructive/5",
  }[tone];
  return (
    <div className={`mb-6 grid gap-1 rounded-lg border px-4 py-3 text-sm ${style}`} role="status">
      {children}
    </div>
  );
}

/** One message per run status, saying why the run ended as it did. */
function RunBanner({
  run,
  running,
  live,
  outcomes,
}: {
  run: RunProgress["run"];
  running: boolean;
  live: boolean;
  outcomes: Record<string, number>;
}) {
  const summary = run.summary ?? {};
  if (running && live) {
    return (
      <div className="mb-6 flex items-center gap-3 rounded-lg border border-primary/30 bg-primary/5 px-4 py-3" role="status">
        <Radar aria-hidden className="size-5 animate-spin text-primary [animation-duration:3s]" />
        <p className="text-sm">Scanning. Results are stored as they arrive, so leaving this page does not stop the scan.</p>
      </div>
    );
  }
  if (running) {
    return (
      <Banner tone="warn">
        <p className="font-medium">This run is marked as running, but this server is not running it.</p>
        <p className="text-muted-foreground">
          It was started from the command line, or the server stopped during it. This page keeps checking for
          new results.
        </p>
      </Banner>
    );
  }
  if (run.status === "failed") {
    return (
      <Banner tone="bad">
        <p className="font-medium">The run failed before it finished. Findings stored until then are kept.</p>
        {summary.error ? <p className="font-mono text-xs break-words text-muted-foreground">{summary.error}</p> : null}
      </Banner>
    );
  }
  if (run.status === "interrupted") {
    return (
      <Banner tone="warn">
        <p className="font-medium">The run was stopped before it finished.</p>
        <p className="text-muted-foreground">
          Findings stored until then are kept. Sources it had not reached were not checked; scan again to finish.
        </p>
      </Banner>
    );
  }
  if (run.status === "partial") {
    const causes: string[] = [];
    const failed = unanswered(outcomes);
    if (failed) causes.push(`${failed.toLocaleString()} source ${failed === 1 ? "call" : "calls"} got no usable answer`);
    for (const limit of summary.limits_reached ?? []) causes.push(LIMIT_NAMES[limit] ?? limit);
    return (
      <Banner tone="warn">
        <p className="font-medium">The run finished, but not everything was checked.</p>
        {causes.length ? (
          <ul className="list-disc pl-5 text-muted-foreground">
            {causes.map((cause) => (
              <li key={cause}>{cause.charAt(0).toUpperCase() + cause.slice(1)}.</li>
            ))}
          </ul>
        ) : null}
        <p className="text-muted-foreground">Missing answers are not negative results.</p>
      </Banner>
    );
  }
  if (summary.out_of_scope) {
    return (
      <Banner tone="info">
        <p className="text-muted-foreground">
          {summary.out_of_scope.toLocaleString()} discovered {summary.out_of_scope === 1 ? "name was" : "names were"}{" "}
          outside the case scope and not scanned. Add them to the scope to include them.
        </p>
      </Banner>
    );
  }
  return null;
}
