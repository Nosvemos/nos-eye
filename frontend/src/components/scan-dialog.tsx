import { Radar } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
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
import { ApiError, post } from "@/lib/api";
import { useSession } from "@/lib/session";

const KINDS: Record<string, { label: string; placeholder: string; help: string }> = {
  domain: {
    label: "Domain",
    placeholder: "example.com",
    help: "DNS, certificates, registration data, archives, subdomain lists, reputation lists, the Microsoft tenant, and known breaches of the domain. With an HIBP key and the domain marked authorized, exposed addresses on it too.",
  },
  ip: {
    label: "IP address",
    placeholder: "192.0.2.10",
    help: "Registration data, the network that announces it, public scan records, Tor relays, and Spamhaus listings. Nothing is sent to the address itself.",
  },
  username: {
    label: "Username",
    placeholder: "example_user",
    help: "Public profile pages on the checked sites. One name on two sites is not proof of one person.",
  },
  email: {
    label: "Email",
    placeholder: "someone@example.com",
    help: "Public profile services and, with a key, breach names. Leaked data itself is never downloaded.",
  },
  organization: {
    label: "Organization",
    placeholder: "Example Holdings Ltd",
    help: "Legal Entity Identifier records with this exact legal name. The same name can belong to companies in other countries.",
  },
};

export function ScanDialog({
  caseId,
  onStarted,
  startOpen = false,
}: {
  caseId: number;
  onStarted?: () => void;
  /** Open at once, as right after a case is created. */
  startOpen?: boolean;
}) {
  const navigate = useNavigate();
  const { session, refresh } = useSession();
  const [open, setOpen] = useState(startOpen);
  const [kind, setKind] = useState("domain");
  const [deep, setDeep] = useState(false);
  const [allSites, setAllSites] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | Error>();
  const defaults = session?.defaults;
  const info = KINDS[kind] ?? KINDS.domain!;
  const running = session?.busy;

  function change(next: boolean) {
    setOpen(next);
    if (next) {
      // A fresh form each time; an old error would describe another attempt.
      setError(undefined);
      setDeep(false);
      setAllSites(false);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError(undefined);
    try {
      const started = await post<{ case: number; run: number }>(`/api/cases/${caseId}/scans`, {
        kind,
        value: String(form.get("value") ?? ""),
        depth: numberField(form, "depth", defaults?.depth ?? 1),
        max_requests: numberField(form, "max_requests", defaults?.max_requests ?? 1000),
        all_sites: kind === "username" && !deep && allSites,
        deep: kind !== "email" && kind !== "organization" && deep,
        max_entities: numberField(form, "max_entities", defaults?.max_entities ?? 500),
        sites: kind === "username" ? String(form.get("sites") ?? "").trim() : "",
        concurrency: numberField(form, "concurrency", defaults?.username_concurrency ?? 8),
      });
      setOpen(false);
      refresh();
      onStarted?.();
      navigate(`/cases/${started.case}/runs/${started.run}`);
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  const conflict = error instanceof ApiError && error.status === 409 ? error.body : null;

  return (
    <Dialog open={open} onOpenChange={change}>
      <DialogTrigger asChild>
        <Button>
          <Radar />
          Scan
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>Start a scan</DialogTitle>
          <DialogDescription>
            Only scan what you are allowed to look into. Sources are asked through their public pages and APIs, within
            their rate limits.
          </DialogDescription>
        </DialogHeader>
        {running ? (
          <p className="rounded-md bg-muted px-3 py-2 text-sm">
            Run {running.run} is still scanning. One scan runs at a time so source limits hold.{" "}
            <Link className="font-medium text-primary underline" to={`/cases/${running.case}/runs/${running.run}`} onClick={() => setOpen(false)}>
              Watch it
            </Link>
          </p>
        ) : null}
        <form onSubmit={submit} className="grid gap-4">
          <div className="grid gap-4 sm:grid-cols-[11rem_1fr]">
            <div className="grid gap-1.5">
              <Label htmlFor="scan-kind">What to scan</Label>
              <Select value={kind} onValueChange={setKind}>
                <SelectTrigger id="scan-kind">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(session?.scan_kinds ?? Object.keys(KINDS)).map((name) => (
                    <SelectItem key={name} value={name}>
                      {KINDS[name]?.label ?? name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="scan-value">{info.label}</Label>
              <Input
                id="scan-value"
                name="value"
                required
                autoFocus
                autoComplete="off"
                spellCheck={false}
                placeholder={info.placeholder}
                className="font-mono"
              />
            </div>
          </div>
          <p className="text-sm text-muted-foreground">{info.help}</p>
          <div className="grid gap-4 sm:grid-cols-2">
            {kind === "domain" || kind === "ip" ? (
              <div className="grid gap-1.5">
                <Label htmlFor="scan-depth">Depth</Label>
                <Input
                  id="scan-depth"
                  name="depth"
                  type="number"
                  min={0}
                  max={defaults?.max_depth ?? 3}
                  defaultValue={defaults?.depth ?? 1}
                  aria-describedby="scan-depth-help"
                />
                <p id="scan-depth-help" className="text-xs text-muted-foreground">
                  How many steps away from the start value to follow.
                </p>
              </div>
            ) : null}
            {kind === "domain" || kind === "ip" ? (
              <div className="grid gap-1.5">
                <Label htmlFor="scan-entities">Entity limit</Label>
                <Input
                  id="scan-entities"
                  name="max_entities"
                  type="number"
                  min={1}
                  defaultValue={defaults?.max_entities ?? 500}
                  aria-describedby="scan-entities-help"
                />
                <p id="scan-entities-help" className="text-xs text-muted-foreground">
                  New hosts and addresses stop being recorded after this many.
                  {defaults ? ` A deep scan uses at least ${defaults.deep_max_entities}.` : ""}
                </p>
              </div>
            ) : null}
            {kind === "username" ? (
              <>
                <div className="grid gap-1.5 sm:col-span-2">
                  <Label htmlFor="scan-sites">Only these sites (optional)</Label>
                  <Input
                    id="scan-sites"
                    name="sites"
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="github, gitlab, reddit"
                    className="font-mono"
                    aria-describedby="scan-sites-help"
                  />
                  <p id="scan-sites-help" className="text-xs text-muted-foreground">
                    Site ids, separated by commas. The Sources page lists every id. Named sites are checked even if
                    unverified; failed sites never are.
                  </p>
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="scan-concurrency">Sites at once</Label>
                  <Input
                    id="scan-concurrency"
                    name="concurrency"
                    type="number"
                    min={1}
                    max={defaults?.max_username_concurrency ?? 32}
                    defaultValue={defaults?.username_concurrency ?? 8}
                  />
                </div>
              </>
            ) : null}
            <div className="grid gap-1.5">
              <Label htmlFor="scan-requests">Request budget</Label>
              <Input
                id="scan-requests"
                name="max_requests"
                type="number"
                min={0}
                max={100000}
                defaultValue={defaults?.max_requests ?? 1000}
                aria-describedby="scan-requests-help"
              />
              <p id="scan-requests-help" className="text-xs text-muted-foreground">
                The scan stops asking sources after this many requests.
              </p>
            </div>
          </div>
          <div className="grid gap-3">
            {kind !== "email" && kind !== "organization" ? (
              <Label className="items-start font-normal">
                <Checkbox checked={deep} onCheckedChange={(value) => setDeep(value === true)} className="mt-0.5" />
                <span className="grid gap-0.5">
                  <span className="font-medium">Deep scan</span>
                  <span className="text-sm text-muted-foreground">
                    {kind === "username"
                      ? "Also checks sites whose check is not verified yet. Takes longer."
                      : "More depth, a larger budget, and the slower sources. Takes longer."}
                  </span>
                </span>
              </Label>
            ) : null}
            {kind === "username" && !deep ? (
              <Label className="items-start font-normal">
                <Checkbox checked={allSites} onCheckedChange={(value) => setAllSites(value === true)} className="mt-0.5" />
                <span className="grid gap-0.5">
                  <span className="font-medium">Include unverified sites</span>
                  <span className="text-sm text-muted-foreground">
                    Their answers are less reliable, so findings from them are marked weak.
                  </span>
                </span>
              </Label>
            ) : null}
          </div>
          {error ? (
            <p role="alert" className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive">
              {error.message}{" "}
              {conflict && typeof conflict.run === "number" ? (
                <Link
                  className="font-medium underline"
                  to={`/cases/${String(conflict.case)}/runs/${conflict.run}`}
                  onClick={() => setOpen(false)}
                >
                  Watch run {conflict.run}
                </Link>
              ) : null}
            </p>
          ) : null}
          <DialogFooter>
            <Button type="submit" disabled={busy || Boolean(running)}>
              <Radar />
              {busy ? "Starting" : running ? "Wait for the running scan" : "Start scan"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** A number input's value; an empty field means the default, not 0. */
function numberField(form: FormData, name: string, fallback: number): number {
  const text = String(form.get(name) ?? "").trim();
  return text === "" ? fallback : Number(text);
}
