import { useEffect, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router";

import { PageHeader } from "@/components/layout";
import { ConfidenceMark, EntityLabel, SeverityMark } from "@/components/marks";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { query, type SearchResult } from "@/lib/api";
import { count, kindName, splitLabel } from "@/lib/format";
import { dataPreview, findingSeverity, findingSummary } from "@/lib/summary";
import { useApi } from "@/lib/use-api";
import { EvidenceLink } from "@/pages/case";

function Highlight({ text, needle }: { text: string; needle: string }) {
  const at = needle ? text.toLocaleLowerCase().indexOf(needle.toLocaleLowerCase()) : -1;
  if (at < 0) return <>{text}</>;
  return (
    <>
      {text.slice(0, at)}
      <mark>{text.slice(at, at + needle.length)}</mark>
      {text.slice(at + needle.length)}
    </>
  );
}

function matchesSummary(kind: string, data: Record<string, unknown>, needle: string): boolean {
  return findingSummary(kind, data).toLocaleLowerCase().includes(needle.trim().toLocaleLowerCase());
}

/** The "key: value" pairs whose value holds the search text, when the summary line does not. */
function matchingFields(data: Record<string, unknown>, needle: string): string {
  const wanted = needle.trim().toLocaleLowerCase();
  const parts: string[] = [];
  for (const [key, value] of Object.entries(data)) {
    const shown =
      typeof value === "string"
        ? value
        : Array.isArray(value) && value.every((item) => typeof item !== "object" || item === null)
          ? value.map(String).join(", ")
          : JSON.stringify(value);
    if (shown && shown.toLocaleLowerCase().includes(wanted)) parts.push(`${key.replace(/_/g, " ")}: ${shown}`);
    if (parts.length === 2) break;
  }
  return parts.join("; ");
}

export function SearchPage() {
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const caseFilter = params.get("case");
  const [text, setText] = useState(q);
  useEffect(() => setText(q), [q]);
  const { data, error, loading, reload } = useApi<SearchResult>(
    q.trim() ? `/api/search${query({ q, case: caseFilter })}` : null,
  );

  function submit(event: FormEvent) {
    event.preventDefault();
    const next = new URLSearchParams(params);
    if (text.trim()) next.set("q", text.trim());
    else next.delete("q");
    setParams(next);
  }

  return (
    <>
      <PageHeader
        title="Search"
        description="Search the values and data of every finding you have stored. Nothing here is sent anywhere."
      >
        <form onSubmit={submit} role="search" className="flex max-w-2xl gap-2">
          <label htmlFor="search-page-input" className="sr-only">
            Search findings
          </label>
          <Input
            id="search-page-input"
            value={text}
            onChange={(event) => setText(event.target.value)}
            placeholder="A domain, name, address or any text"
            autoComplete="off"
            spellCheck={false}
          />
          <Button type="submit">Search</Button>
        </form>
        {caseFilter ? (
          <p className="text-sm text-muted-foreground">
            Only in case {caseFilter}.{" "}
            <button
              type="button"
              className="text-primary underline"
              onClick={() => {
                const next = new URLSearchParams(params);
                next.delete("case");
                setParams(next);
              }}
            >
              Search every case
            </button>
          </p>
        ) : null}
      </PageHeader>
      {!q.trim() ? (
        <Empty title="Type something to search for">
          Matching ignores case. Press <kbd className="rounded border bg-card px-1">/</kbd> anywhere to jump to the search box.
        </Empty>
      ) : error ? (
        <ErrorState error={error} retry={reload} />
      ) : loading && !data ? (
        <Loading rows={3} />
      ) : data ? (
        data.entities.length === 0 && data.findings.length === 0 ? (
          <Empty title={`Nothing matches "${data.query}"`}>Try a shorter part of the value, or check the spelling.</Empty>
        ) : (
          <div className="grid gap-8">
            {data.truncated ? (
              <p className="text-sm text-muted-foreground">Showing the first {data.limit} matches of each kind. Narrow the search to see the rest.</p>
            ) : null}
            <section className="grid gap-2" aria-labelledby="hit-entities">
              <h2 id="hit-entities" className="text-base font-bold">
                {count(data.entities.length, "entity", "entities")}
              </h2>
              <ul className="grid divide-y rounded-lg border bg-card">
                {data.entities.map((entity) => (
                  <li key={entity.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                    <Link to={`/cases/${entity.case_id}/entities/${entity.id}`} className="inline-flex min-w-0 items-baseline gap-1.5 text-sm hover:underline">
                      <EntityLabel type={entity.type} value="" className="gap-1.5" />
                      <span className="font-mono text-[0.8125rem] break-all">
                        <Highlight text={entity.value} needle={data.query} />
                      </span>
                    </Link>
                    <Link to={`/cases/${entity.case_id}`} className="text-xs text-muted-foreground hover:underline">
                      {data.cases[String(entity.case_id)] ?? `case ${entity.case_id}`}
                    </Link>
                  </li>
                ))}
                {data.entities.length === 0 ? <li className="px-4 py-3 text-sm text-muted-foreground">No entity values match.</li> : null}
              </ul>
            </section>
            <section className="grid gap-2" aria-labelledby="hit-findings">
              <h2 id="hit-findings" className="text-base font-bold">
                {count(data.findings.length, "finding")}
              </h2>
              <ul className="grid divide-y rounded-lg border bg-card">
                {data.findings.map((finding) => {
                  const { type, value } = splitLabel(finding.entity);
                  return (
                    <li key={finding.id} className="grid gap-1 px-4 py-2.5">
                      <span className="flex flex-wrap items-center justify-between gap-2">
                        <EntityLabel type={type} value={value} to={`/cases/${finding.case_id}/entities/${finding.entity_id}`} />
                        <ConfidenceMark value={finding.confidence} />
                      </span>
                      <span className="flex flex-wrap items-center gap-2 text-sm">
                        <span className="font-medium">{kindName(finding.kind)}</span>
                        {findingSeverity(finding.data) ? <SeverityMark value={findingSeverity(finding.data)!} /> : null}
                      </span>
                      <span className="text-[0.8125rem] [overflow-wrap:anywhere]">
                        <Highlight text={findingSummary(finding.kind, finding.data)} needle={data.query} />
                      </span>
                      <span className="text-xs text-muted-foreground">
                        from {finding.source} in{" "}
                        <Link to={`/cases/${finding.case_id}`} className="underline hover:text-foreground">
                          {data.cases[String(finding.case_id)] ?? `case ${finding.case_id}`}
                        </Link>
                      </span>
                      {matchesSummary(finding.kind, finding.data, data.query) ? null : (
                        <span className="text-xs text-muted-foreground [overflow-wrap:anywhere]">
                          <Highlight text={matchingFields(finding.data, data.query) || dataPreview(finding.data)} needle={data.query} />
                        </span>
                      )}
                      <EvidenceLink url={finding.evidence_url} />
                    </li>
                  );
                })}
                {data.findings.length === 0 ? <li className="px-4 py-3 text-sm text-muted-foreground">No finding data matches.</li> : null}
              </ul>
            </section>
          </div>
        )
      ) : null}
    </>
  );
}
