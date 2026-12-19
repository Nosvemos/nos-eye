import { GitCompareArrows } from "lucide-react";
import { useRef } from "react";
import { Link, useParams, useSearchParams } from "react-router";

import { FindingLine } from "@/components/finding-line";
import { PageHeader } from "@/components/layout";
import { ConfidenceMark, EntityLabel, OutcomeLabel } from "@/components/marks";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ApiError, query, type ChangeItem, type Changes } from "@/lib/api";
import { day, kindName, runTarget, splitLabel } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { EvidenceLink } from "@/pages/case";

function Items({ items, why }: { items: ChangeItem[]; why?: boolean }) {
  return (
    <ul className="grid divide-y rounded-lg border bg-card">
      {items.map((item) => {
        const { type, value } = splitLabel(item.entity);
        return (
          <li key={`${item.id}`} className="grid gap-1 px-4 py-2.5 sm:grid-cols-[1fr_auto] sm:items-center sm:gap-4">
            <span className="grid min-w-0 gap-0.5">
              <EntityLabel type={type} value={value} />
              <FindingLine className="text-sm" kind={item.kind} data={item.data} source={item.source} />
              {why && item.why ? <span className="text-xs text-muted-foreground">{item.why}</span> : null}
            </span>
            <span className="flex items-center gap-4">
              <ConfidenceMark value={item.confidence} />
              <EvidenceLink url={item.evidence_url} />
            </span>
          </li>
        );
      })}
      {items.length === 0 ? <li className="px-4 py-3 text-sm text-muted-foreground">None.</li> : null}
    </ul>
  );
}

export function ChangesPage() {
  const { caseId } = useParams();
  const id = Number(caseId);
  const [params, setParams] = useSearchParams();
  const from = params.get("from");
  const to = params.get("to");
  const { data: fresh, error, loading, reload } = useApi<Changes>(
    `/api/cases/${id}/changes${query({ from_run: from, to_run: to })}`,
  );
  // When a chosen pair of runs cannot be compared, keep showing the last comparison and its
  // run pickers, with the reason above them, so another pair can be chosen.
  const lastGood = useRef<Changes>(undefined);
  if (fresh) lastGood.current = fresh;
  const data = fresh ?? (error instanceof ApiError && error.status === 400 ? lastGood.current : undefined);
  const pickError = !fresh && data ? error : undefined;

  const crumbs = [
    { to: "/", label: "Cases" },
    { to: `/cases/${id}?tab=runs`, label: data?.case_name ?? `Case ${id}` },
  ];
  if (error && !data) {
    // A case with one run of a target has nothing to compare yet; that is not a failure.
    const nothingYet = error instanceof ApiError && error.status === 400;
    return (
      <>
        <PageHeader crumbs={crumbs} title="Compare runs" />
        {nothingYet ? (
          <Empty
            icon={GitCompareArrows}
            title="Nothing to compare yet"
            action={
              <Button asChild variant="outline" size="sm">
                <Link to={`/cases/${id}?tab=runs`}>Back to the runs</Link>
              </Button>
            }
          >
            {error.message}
          </Empty>
        ) : (
          <ErrorState error={error} retry={reload} />
        )}
      </>
    );
  }
  if (loading && !data) return <Loading />;
  if (!data) return null;

  const pick = (name: "from" | "to", value: string) => {
    const next = new URLSearchParams(params);
    next.set(name, value);
    setParams(next, { replace: true });
  };
  const s = data.summary;
  const sourceRows = Object.entries(data.sources);

  return (
    <>
      <PageHeader
        crumbs={crumbs}
        title="Compare runs"
        description="What a later run found that an earlier one did not, and the other way round. A finding a source could not recheck is not counted as gone."
      >
        <div className="flex flex-wrap items-end gap-4">
          {(["from", "to"] as const).map((name) => (
            <div key={name} className="grid gap-1.5">
              <Label htmlFor={`run-${name}`}>{name === "from" ? "Earlier run" : "Later run"}</Label>
              <Select value={String(data[name].id)} onValueChange={(value) => pick(name, value)}>
                <SelectTrigger id={`run-${name}`} className="w-72">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {data.runs.map((run) => (
                    <SelectItem key={run.id} value={String(run.id)}>
                      Run {run.id}, {runTarget(run.options) ?? "scan"}, {day(run.started_at)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ))}
        </div>
      </PageHeader>
      {pickError ? (
        <p role="alert" className="mb-4 rounded-lg border border-destructive/40 bg-destructive/5 px-4 py-3 text-sm">
          {pickError.message} The comparison below is still the previous one.
        </p>
      ) : null}
      <dl className="mb-6 grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border sm:grid-cols-5">
        {[
          ["New", s.added],
          ["Gone", s.gone],
          ["Not rechecked", s.not_rechecked],
          ["Confidence changed", s.confidence_changed],
          ["Unchanged", s.unchanged],
        ].map(([label, value]) => (
          <div key={label} className="grid gap-0.5 bg-card px-4 py-3">
            <dt className="text-sm text-muted-foreground">{label}</dt>
            <dd className="text-lg font-bold tabular-nums">{Number(value).toLocaleString()}</dd>
          </div>
        ))}
      </dl>
      <div className="grid gap-6">
        <section className="grid gap-2">
          <h2 className="text-base font-bold">New in run {data.to.id}</h2>
          <Items items={data.added} />
        </section>
        <section className="grid gap-2">
          <h2 className="text-base font-bold">Gone since run {data.from.id}</h2>
          <Items items={data.gone} />
        </section>
        {data.not_rechecked.length ? (
          <section className="grid gap-2">
            <h2 className="text-base font-bold">Not rechecked</h2>
            <p className="text-sm text-muted-foreground">The later run could not ask the source again, so these may still hold.</p>
            <Items items={data.not_rechecked} why />
          </section>
        ) : null}
        {data.confidence_changed.length ? (
          <section className="grid gap-2">
            <h2 className="text-base font-bold">Confidence changed</h2>
            <ul className="grid divide-y rounded-lg border bg-card">
              {data.confidence_changed.map((item, index) => {
                const { type, value } = splitLabel(item.entity);
                return (
                  <li key={index} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
                    <span className="grid gap-0.5">
                      <EntityLabel type={type} value={value} />
                      <span className="text-xs text-muted-foreground">
                        {kindName(item.kind)} from {item.source}
                      </span>
                    </span>
                    <span className="flex items-center gap-2 text-sm">
                      <ConfidenceMark value={item.from} />
                      <span className="text-muted-foreground">became</span>
                      <ConfidenceMark value={item.to} />
                    </span>
                  </li>
                );
              })}
            </ul>
          </section>
        ) : null}
        {sourceRows.length ? (
          <section className="grid gap-2">
            <h2 className="text-base font-bold">Source answers in each run</h2>
            <div className="overflow-x-auto rounded-lg border bg-card">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-muted-foreground">
                    <th className="px-3 py-2 font-medium">Source</th>
                    <th className="px-3 py-2 font-medium">Run {data.from.id}</th>
                    <th className="px-3 py-2 font-medium">Run {data.to.id}</th>
                  </tr>
                </thead>
                <tbody>
                  {sourceRows.map(([name, answers]) => (
                    <tr key={name} className="border-b last:border-0">
                      <td className="px-3 py-2 font-medium">{name}</td>
                      {(["from", "to"] as const).map((side) => (
                        <td key={side} className="px-3 py-2">
                          {Object.keys(answers[side]).length ? (
                            <span className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs">
                              {Object.entries(answers[side]).map(([outcome, n]) => (
                                <span key={outcome} className="inline-flex items-center gap-1">
                                  <OutcomeLabel outcome={outcome} />
                                  <span className="tabular-nums">{n}</span>
                                </span>
                              ))}
                            </span>
                          ) : (
                            <span className="text-xs text-muted-foreground">not asked</span>
                          )}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        ) : (
          <Empty title="No source answers to compare" />
        )}
      </div>
    </>
  );
}
