import type { ColumnDef } from "@tanstack/react-table";
import { useMemo, useState } from "react";

import { DataTable } from "@/components/data-table";
import { PageHeader } from "@/components/layout";
import { OutcomeBar, OutcomeLabel } from "@/components/marks";
import { ErrorState, Loading } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { SiteList, SiteRow, SourceRow, Sources } from "@/lib/api";
import { safeHref, typeName } from "@/lib/format";
import { useApi } from "@/lib/use-api";

export function SourcesPage() {
  const [days, setDays] = useState("7");
  const [input, setInput] = useState("all");
  const [status, setStatus] = useState("all");
  const { data, error, loading, reload } = useApi<Sources>(`/api/sources?days=${days}`);
  const inputs = useMemo(() => {
    const counts = new Map<string, number>();
    for (const row of data?.rows ?? []) for (const type of row.accepts) counts.set(type, (counts.get(type) ?? 0) + 1);
    return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [data]);
  const rows = useMemo(
    () =>
      (data?.rows ?? []).filter(
        (row) =>
          (input === "all" || row.accepts.includes(input)) &&
          (status === "all" ||
            (status === "authorized" ? row.needs_authorization : row.status === status)),
      ),
    [data, input, status],
  );
  const columns = useMemo<ColumnDef<SourceRow, unknown>[]>(
    () => [
      {
        id: "name",
        header: "Source",
        accessorFn: (row) => row.name,
        cell: ({ row }) => {
          const href = safeHref(row.original.terms_url);
          return (
            <div className="grid gap-0.5">
              <span className="font-medium">
                {href ? (
                  <a href={href} target="_blank" rel="noopener noreferrer" className="hover:underline">
                    {row.original.name}
                  </a>
                ) : (
                  row.original.name
                )}
              </span>
              <span className="text-xs text-muted-foreground">
                {row.original.kind === "search" ? "search engine" : row.original.accepts.map(typeName).join(", ").toLowerCase()}
              </span>
            </div>
          );
        },
      },
      {
        id: "status",
        header: "Status",
        accessorFn: (row) => row.status,
        cell: ({ row }) => {
          const key = row.original.key;
          return (
            <div className="grid gap-1">
              <Badge variant={row.original.status === "ready" ? "secondary" : "outline"}>{row.original.status.replace(/_/g, " ")}</Badge>
              {key?.env ? (
                <span className="text-xs text-muted-foreground">
                  <code>{key.env}</code> {key.set ? "is set" : key.required ? "is needed" : "is optional"}
                </span>
              ) : null}
              {row.original.needs_authorization ? (
                <span className="text-xs text-muted-foreground">authorized domains only</span>
              ) : null}
            </div>
          );
        },
      },
      { id: "rate", header: "Rate limit", accessorFn: (row) => row.rate, cell: ({ getValue }) => <span className="whitespace-nowrap text-sm">{String(getValue())}</span> },
      {
        id: "rules",
        header: "Storage and use",
        accessorFn: (row) => row.commercial_use,
        cell: ({ row }) => (
          <div className="grid max-w-[18rem] gap-0.5 text-xs">
            <span>{row.original.storage}</span>
            <span className="text-muted-foreground">commercial use: {row.original.commercial_use.replace(/_/g, " ")}</span>
            {row.original.terms_checked_on ? <span className="text-muted-foreground">terms read {row.original.terms_checked_on}</span> : null}
          </div>
        ),
      },
      {
        id: "recent",
        header: "Recent answers",
        accessorFn: (row) => Object.values(row.recent).reduce((a, b) => a + b, 0),
        cell: ({ row }) =>
          Object.keys(row.original.recent).length ? (
            <span className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs">
              {Object.entries(row.original.recent).map(([outcome, n]) => (
                <span key={outcome} className="inline-flex items-center gap-1">
                  <OutcomeLabel outcome={outcome} />
                  <span className="tabular-nums">{n}</span>
                </span>
              ))}
            </span>
          ) : (
            <span className="text-xs text-muted-foreground">not used</span>
          ),
      },
    ],
    [],
  );

  if (error && !data) return <ErrorState error={error} retry={reload} />;
  if (loading && !data) return <Loading />;
  if (!data) return null;
  const sites = data.sites;
  return (
    <>
      <PageHeader
        title="Sources"
        description="Every place nos-eye asks, with its limits and terms. A source that blocks or fails is shown as such, never as not found."
        actions={
          <Select value={days} onValueChange={setDays}>
            <SelectTrigger className="w-44" aria-label="Period for recent answers">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="1">Last day</SelectItem>
              <SelectItem value="7">Last 7 days</SelectItem>
              <SelectItem value="30">Last 30 days</SelectItem>
              <SelectItem value="365">Last year</SelectItem>
            </SelectContent>
          </Select>
        }
      />
      <Card className="mb-6">
        <CardHeader>
          <div className="grid gap-0.5">
            <CardTitle>Username sites</CardTitle>
            <CardDescription>
              {sites.total} sites. A check is verified when a known account is found and random names are not.
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent className="grid gap-4 md:grid-cols-2">
          <dl className="flex gap-8">
            {[
              ["Verified", sites.verified, "used in scans"],
              ["Unverified", sites.unverified, "only when asked for"],
              ["Failed", sites.failed, "never used"],
            ].map(([label, value, hint]) => (
              <div key={label} className="grid gap-0.5">
                <dt className="text-sm text-muted-foreground">{label}</dt>
                <dd className="text-lg font-bold tabular-nums">{value}</dd>
                <dd className="text-xs text-muted-foreground">{hint}</dd>
              </div>
            ))}
          </dl>
          <OutcomeBar outcomes={sites.recent} />
        </CardContent>
      </Card>
      <DataTable
        columns={columns}
        data={rows}
        filterLabel="Filter sources"
        pageSize={50}
        toolbar={
          <>
            <Select value={input} onValueChange={setInput}>
              <SelectTrigger className="h-8 w-44" aria-label="Input type">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Every input</SelectItem>
                {inputs.map(([type, n]) => (
                  <SelectItem key={type} value={type}>
                    {typeName(type)} ({n})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={status} onValueChange={setStatus}>
              <SelectTrigger className="h-8 w-48" aria-label="Status">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Every status</SelectItem>
                <SelectItem value="ready">Ready</SelectItem>
                <SelectItem value="needs key">Needs a key</SelectItem>
                <SelectItem value="authorized">Authorized only</SelectItem>
              </SelectContent>
            </Select>
          </>
        }
      />
      <SiteTable days={days} />
    </>
  );
}

const STATE_HINTS: Record<SiteRow["state"], string> = {
  verified: "checked in every username scan",
  unverified: "checked only when named",
  failed: "never checked",
};

/** Every username site by id: the ids the scan dialog's site field and `--sites` take. */
function SiteTable({ days }: { days: string }) {
  const [state, setState] = useState("all");
  const { data, error, loading, reload } = useApi<SiteList>(`/api/sites?days=${days}`);
  const columns = useMemo<ColumnDef<SiteRow, unknown>[]>(
    () => [
      {
        id: "id",
        header: "Id",
        accessorFn: (row) => `${row.id} ${row.name}`,
        cell: ({ row }) => (
          <div className="grid gap-0.5">
            <code className="text-sm">{row.original.id}</code>
            <span className="text-xs text-muted-foreground">{row.original.name}</span>
          </div>
        ),
      },
      { id: "category", header: "Category", accessorFn: (row) => row.category, cell: ({ getValue }) => <span className="text-sm">{String(getValue())}</span> },
      {
        id: "state",
        header: "State",
        accessorFn: (row) => row.state,
        cell: ({ row }) => (
          <div className="grid gap-1">
            <Badge variant={row.original.state === "verified" ? "secondary" : "outline"} className="w-fit">
              {row.original.state}
            </Badge>
            <span className="text-xs text-muted-foreground">
              {STATE_HINTS[row.original.state]}
              {row.original.checked_at ? `, checked ${row.original.checked_at.slice(0, 10)}` : ""}
            </span>
          </div>
        ),
      },
      {
        id: "recent",
        header: "Recent answers",
        accessorFn: (row) => Object.values(row.recent).reduce((a, b) => a + b, 0),
        cell: ({ row }) =>
          Object.keys(row.original.recent).length ? (
            <span className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs">
              {Object.entries(row.original.recent).map(([outcome, n]) => (
                <span key={outcome} className="inline-flex items-center gap-1">
                  <OutcomeLabel outcome={outcome} />
                  <span className="tabular-nums">{n}</span>
                </span>
              ))}
            </span>
          ) : (
            <span className="text-xs text-muted-foreground">not used</span>
          ),
      },
    ],
    [],
  );
  const rows = useMemo(
    () => (data ? data.sites.filter((site) => state === "all" || site.state === state) : []),
    [data, state],
  );
  return (
    <section className="mt-8 grid gap-3" aria-labelledby="site-list-title">
      <div className="grid gap-0.5">
        <h2 id="site-list-title" className="text-lg font-semibold">
          Username site list
        </h2>
        <p className="text-sm text-muted-foreground">
          The id is what a username scan's site field takes, like <code>github, gitlab</code>. The same list is{" "}
          <code>nos-eye sites</code> on the command line.
        </p>
      </div>
      {error && !data ? (
        <ErrorState error={error} retry={reload} />
      ) : loading && !data ? (
        <Loading />
      ) : (
        <DataTable
          columns={columns}
          data={rows}
          filterLabel="Filter sites by id or name"
          pageSize={50}
          empty="No site in this state."
          toolbar={
            <Select value={state} onValueChange={setState}>
              <SelectTrigger className="w-44" aria-label="Site state">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All states</SelectItem>
                <SelectItem value="verified">Verified</SelectItem>
                <SelectItem value="unverified">Unverified</SelectItem>
                <SelectItem value="failed">Failed</SelectItem>
              </SelectContent>
            </Select>
          }
        />
      )}
    </section>
  );
}
