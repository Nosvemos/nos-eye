import { FolderPlus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { PageHeader } from "@/components/layout";
import { OutcomeBar, RunStatus } from "@/components/marks";
import { NewCaseButton } from "@/components/new-case";
import { Empty, ErrorState, FormError, Loading } from "@/components/states";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { post, type Dashboard, type Run } from "@/lib/api";
import { ago, day, runTarget } from "@/lib/format";
import { useApi } from "@/lib/use-api";

function LastScan({ run }: { run: Run | null }) {
  if (!run) return <p className="text-xs text-muted-foreground">Not scanned yet</p>;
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
  return (
    <>
      <PageHeader
        title="Cases"
        description="Each case keeps its scans, findings and the evidence for them. When its retention period ends, it takes no new scans and can be purged."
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
      <ExpiredNotice cases={data.cases.filter((item) => item.expired)} onPurged={reload} />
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
                      <LastScan run={item.last_run} />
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

function ExpiredNotice({ cases, onPurged }: { cases: Dashboard["cases"]; onPurged: () => void }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();
  if (cases.length === 0) return null;
  const many = cases.length > 1;

  async function purge() {
    setBusy(true);
    setError(undefined);
    try {
      await post("/api/purge", { confirm: true });
      setOpen(false);
      onPurged();
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Alert className="mb-6 border-weak/50">
      <AlertTitle>
        {many ? `${cases.length} cases are` : "One case is"} past the end of the retention period
      </AlertTitle>
      <AlertDescription>
        <p>
          {many
            ? "They take no new scans. Keep one longer from its page, or delete them all now."
            : "It takes no new scans. Keep it longer from its page, or delete it now."}{" "}
          This is the same as{" "}
          <code className="font-mono text-[0.8125rem]">nos-eye purge --expired</code>.
        </p>
        <Dialog
          open={open}
          onOpenChange={(next) => {
            setOpen(next);
            if (next) setError(undefined);
          }}
        >
          <DialogTrigger asChild>
            <Button size="sm" variant="outline" className="mt-2 w-fit text-destructive hover:text-destructive">
              <Trash2 />
              Delete expired cases
            </Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Delete {many ? `${cases.length} expired cases` : "the expired case"}?</DialogTitle>
              <DialogDescription>
                Their runs, findings, links and scope are removed from the database. This cannot be undone. Exported
                reports are not affected.
              </DialogDescription>
            </DialogHeader>
            <ul className="grid gap-1 text-sm">
              {cases.map((item) => (
                <li key={item.id}>
                  <span className="font-medium">{item.name}</span>
                  <span className="text-muted-foreground">, case {item.id}, ended {day(item.expires_at)}</span>
                </li>
              ))}
            </ul>
            <FormError error={error} />
            <DialogFooter>
              <DialogClose asChild>
                <Button variant="ghost">Keep them</Button>
              </DialogClose>
              <Button variant="destructive" onClick={purge} disabled={busy}>
                {busy ? "Deleting" : many ? `Delete ${cases.length} cases` : "Delete 1 case"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </AlertDescription>
    </Alert>
  );
}
