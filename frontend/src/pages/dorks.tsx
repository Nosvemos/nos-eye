import { Download, ExternalLink, ShieldCheck, TextSearch } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router";

import { PageHeader } from "@/components/layout";
import { OutcomeLabel } from "@/components/marks";
import { Empty, ErrorState, FormError, Loading } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  post,
  type Dashboard,
  type Dork,
  type DorkAnswer,
  type DorkAnswerItem,
  type DorkCatalog,
  type Json,
} from "@/lib/api";
import { count, OUTCOME_NAMES, safeHref } from "@/lib/format";
import { useSession } from "@/lib/session";
import { useApi } from "@/lib/use-api";

const KINDS: Record<string, { label: string; placeholder: string }> = {
  domain: { label: "Domain", placeholder: "example.com" },
  username: { label: "Username", placeholder: "example_user" },
  email: { label: "Email", placeholder: "someone@example.com" },
  organization: { label: "Organization", placeholder: "Example Org" },
};

const ENGINE_NAMES: Record<string, string> = {
  google: "Google",
  bing: "Bing",
  duckduckgo: "DuckDuckGo",
  brave: "Brave",
  startpage: "Startpage",
  mojeek: "Mojeek",
  yandex: "Yandex",
};

function titleCase(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** The variables a target offers: its own kind, and an organization name next to a domain. */
function offered(kind: string, withOrganization: boolean): Set<string> {
  const names = new Set([kind]);
  if (kind === "domain" && withOrganization) names.add("organization");
  return names;
}

function applies(dork: Dork, names: Set<string>): boolean {
  return dork.requires.every((name) => names.has(name));
}

function download(text: string, type: string, name: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** How the queries ended, as "3 found, 2 not found, 1 skipped." in outcome order. */
function outcomeSummary(items: DorkAnswerItem[]): string {
  const tally = new Map<string, number>();
  for (const item of items) {
    const outcome = item.outcome ?? "skipped";
    tally.set(outcome, (tally.get(outcome) ?? 0) + 1);
  }
  const parts = Object.keys(OUTCOME_NAMES)
    .filter((outcome) => tally.has(outcome))
    .map((outcome) => `${tally.get(outcome)} ${OUTCOME_NAMES[outcome]}`);
  return parts.length ? `${parts.join(", ")}.` : "";
}

function fileStem(target: string): string {
  return `nos-eye-dorks-${target.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 60)}`;
}

export function DorksPage() {
  const { session, refresh } = useSession();
  const [params, setParams] = useSearchParams();
  const catalog = useApi<DorkCatalog>("/api/dorks");
  const cases = useApi<Dashboard>("/api/dashboard");
  const [caseId, setCaseId] = useState(params.get("case") ?? "");
  const [kind, setKind] = useState(params.get("kind") && KINDS[params.get("kind")!] ? params.get("kind")! : "domain");
  const [value, setValue] = useState(params.get("value") ?? "");
  const [organization, setOrganization] = useState("");
  const [mode, setMode] = useState<"links" | "api">("links");
  const [chosen, setChosen] = useState<string[]>([]);
  const [provider, setProvider] = useState("");
  const [save, setSave] = useState(false);
  const [budget, setBudget] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();
  const [answer, setAnswer] = useState<{ data: DorkAnswer; caseId: number; kind: string } | null>(null);

  const caseList = cases.data?.cases ?? [];
  useEffect(() => {
    // Pick the newest open case when none was named, as most work happens there.
    if (!caseId && caseList.length) {
      const open = caseList.find((item) => !item.expired) ?? caseList[0]!;
      setCaseId(String(open.id));
    }
  }, [caseId, caseList]);

  const withOrganization = organization.trim() !== "";
  const dorks = useMemo(() => {
    const names = offered(kind, withOrganization);
    return (catalog.data?.dorks ?? []).filter((dork) => applies(dork, names));
  }, [catalog.data, kind, withOrganization]);
  const categories = useMemo(() => [...new Set(dorks.map((dork) => dork.category))], [dorks]);
  const providers = catalog.data?.providers ?? [];
  const api = providers.find((item) => item.name === provider) ?? providers[0];
  const selectedCase = caseList.find((item) => String(item.id) === caseId);
  // The target of the case's last scan fills the form when the case changes, until the reader types their own.
  const [filled, setFilled] = useState<string | null>(null);
  useEffect(() => {
    const options = selectedCase?.last_run?.options ?? {};
    const lastKind = typeof options.kind === "string" ? options.kind : "";
    const lastTarget = typeof options.target === "string" ? options.target : "";
    if (!lastTarget || !KINDS[lastKind]) return;
    if (value !== "" && value !== filled) return;
    if (value === lastTarget && kind === lastKind) return;
    setKind(lastKind);
    setValue(lastTarget);
    setFilled(lastTarget);
  }, [selectedCase]);
  const running = session?.busy;

  function changeKind(next: string) {
    setKind(next);
    setChosen([]);
    setAnswer(null);
  }

  function toggle(category: string, on: boolean) {
    setChosen((current) => (on ? [...current, category] : current.filter((item) => item !== category)));
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!caseId) return;
    setBusy(true);
    setError(undefined);
    const body: Record<string, Json> = {
      kind,
      value: value.trim(),
      organization: kind === "domain" ? organization.trim() : "",
      mode,
      categories: chosen.filter((item) => categories.includes(item)),
    };
    if (mode === "api") {
      body.provider = api?.name ?? "";
      body.save = save && Boolean(api?.results_storable);
      if (budget.trim()) body.max_requests = Number(budget);
    }
    try {
      const data = await post<DorkAnswer>(`/api/cases/${caseId}/dorks`, body);
      setAnswer({ data, caseId: Number(caseId), kind });
      setParams({ case: caseId, kind, value: value.trim() }, { replace: true });
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
      if (mode === "api") refresh();
    }
  }

  if (catalog.error && !catalog.data) return <ErrorState error={catalog.error} retry={catalog.reload} />;
  if (cases.error && !cases.data) return <ErrorState error={cases.error} retry={cases.reload} />;
  if (!catalog.data || !cases.data) return <Loading />;

  const info = KINDS[kind] ?? KINDS.domain!;
  return (
    <>
      <PageHeader
        title="Search dorks"
        description="Search queries that find public pages about a target. With links only, nos-eye builds the search links and sends nothing until you open one. With a search API, it sends the queries and shows the results once."
      />
      {caseList.length === 0 ? (
        <Empty icon={TextSearch} title="Create a case first" action={<Button asChild size="sm"><Link to="/">Go to the cases</Link></Button>}>
          Dorks run inside a case, so its scope decides which exposure dorks may run.
        </Empty>
      ) : (
        <div className="grid gap-6">
          <form onSubmit={submit} className="grid gap-5 rounded-lg border bg-card p-4 sm:p-5">
            <div className="grid gap-4 md:grid-cols-[minmax(0,14rem)_10rem_minmax(0,1fr)]">
              <div className="grid gap-1.5">
                <Label htmlFor="dork-case">Case</Label>
                <Select value={caseId} onValueChange={(next) => { setCaseId(next); setAnswer(null); }}>
                  <SelectTrigger id="dork-case">
                    <SelectValue placeholder="Choose a case" />
                  </SelectTrigger>
                  <SelectContent>
                    {caseList.map((item) => (
                      <SelectItem key={item.id} value={String(item.id)}>
                        {item.name} (case {item.id}){item.expired ? ", expired" : ""}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="dork-kind">Type</Label>
                <Select value={kind} onValueChange={changeKind}>
                  <SelectTrigger id="dork-kind">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {catalog.data.kinds.map((name) => (
                      <SelectItem key={name} value={name}>
                        {KINDS[name]?.label ?? name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="dork-value">{info.label}</Label>
                <Input
                  id="dork-value"
                  value={value}
                  onChange={(event) => setValue(event.target.value)}
                  required
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={info.placeholder}
                  className={kind === "organization" ? undefined : "font-mono"}
                />
              </div>
            </div>
            {kind === "domain" ? (
              <div className="grid max-w-md gap-1.5">
                <Label htmlFor="dork-org">Organization name (optional)</Label>
                <Input
                  id="dork-org"
                  value={organization}
                  onChange={(event) => setOrganization(event.target.value)}
                  autoComplete="off"
                  placeholder="Example Org"
                  aria-describedby="dork-org-help"
                />
                <p id="dork-org-help" className="text-xs text-muted-foreground">
                  Adds the organization dorks for this domain.
                </p>
              </div>
            ) : null}
            <fieldset className="grid gap-2">
              <legend className="mb-2 text-sm font-medium">
                Categories <span className="font-normal text-muted-foreground">(none chosen means all)</span>
              </legend>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                {categories.map((category) => (
                  <Label key={category} className="font-normal">
                    <Checkbox checked={chosen.includes(category)} onCheckedChange={(on) => toggle(category, on === true)} />
                    {titleCase(category)}
                    <span className="text-muted-foreground tabular-nums">
                      {dorks.filter((dork) => dork.category === category).length}
                    </span>
                  </Label>
                ))}
              </div>
            </fieldset>
            <div className="grid gap-3">
              <Tabs value={mode} onValueChange={(next) => setMode(next as "links" | "api")}>
                <TabsList aria-label="How to run the dorks">
                  <TabsTrigger value="links">Links only</TabsTrigger>
                  <TabsTrigger value="api">Search API</TabsTrigger>
                </TabsList>
              </Tabs>
              {mode === "links" ? (
                <p className="text-sm text-muted-foreground">
                  Nothing is sent. Opening a link sends the query to that search engine from your browser.
                </p>
              ) : (
                <div className="grid gap-4">
                  <div className="grid gap-4 sm:grid-cols-[12rem_12rem]">
                    <div className="grid gap-1.5">
                      <Label htmlFor="dork-provider">Search API</Label>
                      <Select value={api?.name ?? ""} onValueChange={(next) => { setProvider(next); setSave(false); }}>
                        <SelectTrigger id="dork-provider">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {providers.map((item) => (
                            <SelectItem key={item.name} value={item.name}>
                              {ENGINE_NAMES[item.name] ?? item.name}
                              {item.has_key ? "" : " (no key)"}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="grid gap-1.5">
                      <Label htmlFor="dork-budget">Request budget</Label>
                      <Input
                        id="dork-budget"
                        type="number"
                        min={0}
                        max={1000}
                        value={budget}
                        placeholder={String(catalog.data.max_requests)}
                        onChange={(event) => setBudget(event.target.value)}
                      />
                    </div>
                  </div>
                  {api && !api.has_key ? (
                    <p className="text-sm">
                      No key is set. Set <code className="font-mono">{api.key_env}</code> before starting{" "}
                      <code className="font-mono">nos-eye web</code>; without it every query is answered as skipped,
                      never as nothing found.
                    </p>
                  ) : null}
                  <p className="text-sm text-muted-foreground">{api?.storage_note}</p>
                  <Label className="items-start font-normal">
                    <Checkbox
                      checked={save && Boolean(api?.results_storable)}
                      disabled={!api?.results_storable}
                      onCheckedChange={(on) => setSave(on === true)}
                      className="mt-0.5"
                    />
                    <span className="grid gap-0.5">
                      <span className="font-medium">Save the results to the case</span>
                      <span className="text-sm text-muted-foreground">
                        {api?.results_storable
                          ? "Only on a plan whose terms allow keeping results. Saved results are weak findings."
                          : "This search API's terms do not allow keeping its results."}
                      </span>
                    </span>
                  </Label>
                </div>
              )}
            </div>
            {selectedCase?.expired && mode === "api" ? (
              <p className="text-sm">
                This case's retention period has ended, so it takes no new runs. Links still work.
              </p>
            ) : null}
            {running && mode === "api" ? (
              <p className="rounded-md bg-muted px-3 py-2 text-sm">
                Run {running.run} is still scanning. Search API queries wait until it ends, so source limits hold.
              </p>
            ) : null}
            <FormError error={error} />
            <div>
              <Button type="submit" disabled={busy || !caseId || (mode === "api" && Boolean(running))}>
                <TextSearch />
                {busy ? (mode === "api" ? "Running queries" : "Building") : mode === "api" ? "Run queries" : "Build links"}
              </Button>
            </div>
          </form>
          {answer ? (
            <Answer answer={answer.data} caseId={answer.caseId} kind={answer.kind} />
          ) : (
            <Catalog dorks={dorks} kind={kind} />
          )}
        </div>
      )}
    </>
  );
}

function Catalog({ dorks, kind }: { dorks: Dork[]; kind: string }) {
  const groups = groupBy(dorks, (dork) => dork.category);
  return (
    <section aria-labelledby="catalog-title" className="grid gap-4">
      <div>
        <h2 id="catalog-title" className="text-base font-bold">
          {count(dorks.length, "dork")} for {KINDS[kind]?.label.toLowerCase() ?? kind} targets
        </h2>
        <p className="text-sm text-muted-foreground">
          The values in braces are filled in from the target. Exposure dorks run only on a domain marked authorized in
          the case scope.
        </p>
      </div>
      {[...groups].map(([category, items]) => (
        <section key={category} className="grid gap-2">
          <h3 className="text-sm font-bold">{titleCase(category)}</h3>
          <ul className="grid gap-2">
            {items.map((dork) => (
              <li key={dork.id} className="grid gap-1 rounded-md border bg-card px-3 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{dork.title}</span>
                  {dork.scope === "authorized" ? <Badge>Authorized domains only</Badge> : null}
                </div>
                <code className="font-mono text-[0.8125rem] break-all">{dork.query}</code>
                <p className="text-sm text-muted-foreground">{dork.why}</p>
              </li>
            ))}
          </ul>
        </section>
      ))}
    </section>
  );
}

function Answer({
  answer,
  caseId,
  kind,
}: {
  answer: DorkAnswer;
  caseId: number;
  kind: string;
}) {
  const groups = groupBy(answer.dorks, (dork) => dork.category);
  const stem = fileStem(answer.target);
  const api = answer.mode === "api";
  return (
    <section aria-labelledby="answer-title" className="grid gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="grid gap-1">
          <h2 id="answer-title" className="text-base font-bold">
            {count(answer.counts.total, "dork")} for <span className="font-mono">{answer.target}</span>
          </h2>
          <p className="text-sm text-muted-foreground">
            {api ? outcomeSummary(answer.dorks) : `${answer.counts.ready} ready, ${answer.counts.skipped} skipped.`}{" "}
            {api ? (
              <>
                Sent through the {ENGINE_NAMES[answer.provider ?? ""] ?? answer.provider} search API
                {answer.run ? (
                  <>
                    {" "}as{" "}
                    <Link className="text-primary underline" to={`/cases/${caseId}/runs/${answer.run}`}>
                      run {answer.run}
                    </Link>
                  </>
                ) : null}
                .{answer.saved ? ` Saved ${count(answer.saved, "result")} to case ${caseId}.` : ""}
              </>
            ) : (
              "No search requests were sent."
            )}
          </p>
          {api && answer.storage_note ? <p className="text-sm text-muted-foreground">{answer.storage_note}</p> : null}
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => download(answer.files.html, "text/html", `${stem}.html`)}>
            <Download />
            HTML
          </Button>
          <Button variant="outline" size="sm" onClick={() => download(answer.files.json, "application/json", `${stem}.json`)}>
            <Download />
            JSON
          </Button>
        </div>
      </div>
      {answer.results_withheld ? <p className="text-sm">{answer.results_withheld}</p> : null}
      {api && answer.results_withheld === null && !answer.saved ? (
        <p className="text-sm">The downloads keep only the number of results, because they were not saved.</p>
      ) : null}
      {answer.counts.not_authorized > 0 && kind === "domain" ? (
        <AuthorizeDomain caseId={caseId} domain={answer.target} skipped={answer.counts.not_authorized} />
      ) : null}
      {[...groups].map(([category, items]) => (
        <section key={category} className="grid gap-2">
          <h3 className="text-sm font-bold">{titleCase(category)}</h3>
          <ul className="grid gap-2">
            {items.map((item) => (
              <DorkRow key={item.id} item={item} api={api} />
            ))}
          </ul>
        </section>
      ))}
    </section>
  );
}

function DorkRow({ item, api }: { item: DorkAnswerItem; api: boolean }) {
  return (
    <li className="grid gap-1.5 rounded-md border bg-card px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{item.title}</span>
        {item.scope === "authorized" ? <Badge>Authorized domains only</Badge> : null}
        {item.outcome ? (
          <span className="ml-auto text-sm">
            <OutcomeLabel outcome={item.outcome} />
            {item.outcome === "found" || item.outcome === "not_found" ? (
              <span className="text-muted-foreground">, {count(item.result_count, "result")}</span>
            ) : null}
          </span>
        ) : null}
      </div>
      {item.query ? (
        <code className="font-mono text-[0.8125rem] break-all">{item.query}</code>
      ) : null}
      {item.reason ? <p className="text-sm">{item.reason}</p> : null}
      {!api && item.query && Object.keys(item.links).length ? (
        <ul className="flex flex-wrap gap-1.5" aria-label="Search links">
          {Object.entries(item.links).map(([engine, url]) => {
            const href = safeHref(url);
            return href ? (
              <li key={engine}>
                <a
                  href={href}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-sm hover:border-primary/50 hover:bg-accent"
                >
                  {ENGINE_NAMES[engine] ?? engine}
                  <ExternalLink aria-hidden className="size-3 text-muted-foreground" />
                </a>
              </li>
            ) : null;
          })}
        </ul>
      ) : null}
      {item.results.length ? (
        <ol className="grid gap-2 border-l pl-3">
          {item.results.map((hit) => {
            const href = safeHref(hit.url);
            return (
              <li key={hit.url} className="grid gap-0.5">
                {href ? (
                  <a href={href} target="_blank" rel="noopener noreferrer" className="font-medium text-primary underline-offset-2 hover:underline">
                    {hit.title || hit.url}
                  </a>
                ) : (
                  <span className="font-medium">{hit.title}</span>
                )}
                <span className="font-mono text-xs break-all text-muted-foreground">{hit.url}</span>
                {hit.snippet ? <span className="text-sm text-muted-foreground">{hit.snippet}</span> : null}
              </li>
            );
          })}
        </ol>
      ) : null}
      <p className="text-xs text-muted-foreground">{item.why}</p>
    </li>
  );
}

function AuthorizeDomain({ caseId, domain, skipped }: { caseId: number; domain: string; skipped: number }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<Error>();

  async function authorize() {
    setBusy(true);
    setError(undefined);
    try {
      await post(`/api/cases/${caseId}/scope`, { kind: "domain", value: domain, authorized: true });
      setDone(true);
      setOpen(false);
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <p className="rounded-md border px-3 py-2 text-sm">
        <span className="font-mono">{domain}</span> is now authorized in case {caseId}. Run the dorks again to include
        the exposure dorks.
      </p>
    );
  }
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border px-3 py-2">
      <p className="text-sm">
        {count(skipped, "exposure dork")} skipped: <span className="font-mono">{domain}</span> is not marked authorized
        in the case scope.
      </p>
      <Dialog open={open} onOpenChange={(next) => { setOpen(next); if (next) setError(undefined); }}>
        <DialogTrigger asChild>
          <Button variant="outline" size="sm">
            <ShieldCheck />
            Mark authorized
          </Button>
        </DialogTrigger>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Mark {domain} authorized?</DialogTitle>
            <DialogDescription>
              Exposure dorks look for files and pages a site should not show, such as configuration files and
              directory listings. Mark a domain authorized only if you own it or have written permission to test it.
              This is the same as <code className="font-mono">nos-eye scope add {caseId} domain {domain} --authorized</code>.
            </DialogDescription>
          </DialogHeader>
          <FormError error={error} />
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="ghost">Cancel</Button>
            </DialogClose>
            <Button onClick={authorize} disabled={busy}>
              {busy ? "Saving" : "I am allowed to test it"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function groupBy<T>(items: T[], key: (item: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const name = key(item);
    if (!groups.has(name)) groups.set(name, []);
    groups.get(name)!.push(item);
  }
  return groups;
}
