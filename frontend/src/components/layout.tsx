import {
  AlertTriangle,
  ChevronRight,
  FolderSearch,
  Link2,
  Menu,
  Radar,
  Search,
  ServerCog,
  TextSearch,
} from "lucide-react";
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate, useSearchParams } from "react-router";

import { Logo } from "@/components/logo";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useSession } from "@/lib/session";
import { cn } from "@/lib/utils";

const NAV = [
  { to: "/", label: "Cases", icon: FolderSearch, end: true },
  { to: "/search", label: "Search", icon: Search, end: false },
  { to: "/dorks", label: "Dorks", icon: TextSearch, end: false },
  { to: "/pivots", label: "Pivot links", icon: Link2, end: false },
  { to: "/sources", label: "Sources", icon: ServerCog, end: false },
];

function SearchBox({ onDone }: { onDone?: () => void }) {
  const id = useId();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const location = useLocation();
  const onSearch = location.pathname === "/search";
  const q = onSearch ? (params.get("q") ?? "") : "";
  const [text, setText] = useState(q);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    // Follow the address: a search made on the search page, or leaving it.
    setText(q);
  }, [q]);

  useEffect(() => {
    // "/" jumps to search, as in most tools; not while typing somewhere.
    function onKey(event: KeyboardEvent) {
      const target = event.target as HTMLElement | null;
      const typing = target?.closest("input, textarea, select, [contenteditable=true]");
      // The desktop sidebar and the mobile menu each have a box; only a visible one answers.
      const visible = input.current !== null && input.current.offsetParent !== null;
      if (event.key === "/" && visible && !typing && !event.metaKey && !event.ctrlKey && !event.altKey) {
        event.preventDefault();
        input.current?.focus();
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  function submit(event: FormEvent) {
    event.preventDefault();
    const q = text.trim();
    if (!q) return;
    navigate(`/search?q=${encodeURIComponent(q)}`);
    onDone?.();
  }

  return (
    <form role="search" onSubmit={submit} className="relative">
      <label htmlFor={id} className="sr-only">
        Search every case
      </label>
      <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
      <Input
        id={id}
        ref={input}
        value={text}
        onChange={(event) => setText(event.target.value)}
        placeholder="Search findings"
        className="h-8 bg-background pr-8 pl-8"
        autoComplete="off"
        spellCheck={false}
      />
      <kbd className="pointer-events-none absolute top-1/2 right-2 -translate-y-1/2 rounded border bg-card px-1 text-[0.6875rem] text-muted-foreground">
        /
      </kbd>
    </form>
  );
}

function ScanStatus({ onNavigate }: { onNavigate?: () => void }) {
  const { session, error } = useSession();
  const busy = session?.busy;
  if (error) {
    // The last known state may be stale, so neither "running" nor "not running" is said.
    return (
      <p className="flex items-center gap-2 text-xs text-muted-foreground">
        <span aria-hidden className="size-1.5 rounded-full bg-destructive" />
        Server not answering
      </p>
    );
  }
  if (!busy) {
    return (
      <p className="flex items-center gap-2 text-xs text-muted-foreground">
        <span aria-hidden className="size-1.5 rounded-full border border-muted-foreground" />
        No scan running
      </p>
    );
  }
  return (
    <Link
      to={`/cases/${busy.case}/runs/${busy.run}`}
      onClick={onNavigate}
      className="relative flex items-center gap-2 overflow-hidden rounded-md border border-foreground/15 bg-foreground/5 px-2 py-1.5 text-xs font-medium hover:bg-foreground/10"
    >
      <span aria-hidden className="animate-sweep pointer-events-none absolute inset-y-0 left-0 w-1/3 bg-gradient-to-r from-transparent via-foreground/10 to-transparent" />
      <Radar aria-hidden className="size-3.5 animate-spin [animation-duration:3s]" />
      Run {busy.run} is scanning
    </Link>
  );
}

/** Shown on every page while the server does not answer: what is on screen may be old. */
function ServerDown() {
  const { error } = useSession();
  if (!error) return null;
  return (
    <Alert variant="destructive" className="mb-4">
      <AlertTriangle />
      <AlertTitle>The nos-eye server is not answering</AlertTitle>
      <AlertDescription>
        <p>
          What this page shows may be out of date. Check that <code>nos-eye web</code> is still running, then
          reload the page.
        </p>
      </AlertDescription>
    </Alert>
  );
}

function NavList({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <nav aria-label="Main">
      <ul className="grid gap-0.5">
        {NAV.map(({ to, label, icon: Icon, end }) => (
          <li key={to}>
            <NavLink
              to={to}
              end={end}
              onClick={onNavigate}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground",
                  isActive && "bg-accent text-foreground shadow-[inset_2px_0_0_var(--foreground)]",
                )
              }
            >
              <Icon aria-hidden className="size-4" />
              {label}
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}

function Brand({ onNavigate }: { onNavigate?: () => void }) {
  const { session } = useSession();
  return (
    <Link to="/" onClick={onNavigate} className="flex items-center gap-2.5 rounded-md">
      <Logo className="size-7" />
      <span className="grid leading-tight">
        <span className="text-[0.9375rem] font-bold tracking-tight">nos-eye</span>
        <span className="text-[0.6875rem] text-muted-foreground">
          {session ? `v${session.version}, local only` : "local only"}
        </span>
      </span>
    </Link>
  );
}

function SidebarBody({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <div className="flex h-full flex-col gap-5 p-4">
      <Brand onNavigate={onNavigate} />
      <SearchBox onDone={onNavigate} />
      <NavList onNavigate={onNavigate} />
      <div className="mt-auto grid gap-3">
        <ScanStatus onNavigate={onNavigate} />
        <p className="text-[0.6875rem] leading-4 text-muted-foreground">
          Findings are evidence, not identity. The same name on two sites is not the same person.
        </p>
      </div>
    </div>
  );
}

export function Layout() {
  const [open, setOpen] = useState(false);
  const location = useLocation();
  const main = useRef<HTMLElement>(null);

  useEffect(() => {
    // Move focus to the new page, as a full page load would.
    main.current?.focus({ preventScroll: true });
    window.scrollTo({ top: 0 });
  }, [location.pathname]);

  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[15rem_1fr]">
      <a
        href="#main"
        className="sr-only z-50 rounded-md bg-card px-3 py-2 focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to content
      </a>
      <aside className="sticky top-0 hidden h-dvh border-r bg-sidebar/80 backdrop-blur-xl lg:block">
        <SidebarBody />
      </aside>
      <header className="sticky top-0 z-30 flex items-center justify-between border-b bg-sidebar/95 px-4 py-2.5 backdrop-blur lg:hidden">
        <Brand />
        <Button variant="ghost" size="icon" aria-label="Open the menu" onClick={() => setOpen(true)}>
          <Menu />
        </Button>
      </header>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="top-0 left-0 h-dvh max-w-[18rem] translate-x-0 translate-y-0 rounded-none border-y-0 border-l-0 bg-sidebar p-0 sm:max-w-[18rem]">
          <DialogTitle className="sr-only">Menu</DialogTitle>
          <DialogDescription className="sr-only">Pages and search</DialogDescription>
          <SidebarBody onNavigate={() => setOpen(false)} />
        </DialogContent>
      </Dialog>
      <main id="main" ref={main} tabIndex={-1} className="min-w-0 outline-none">
        <div key={location.pathname} className="animate-page-in mx-auto w-full max-w-[82rem] px-4 py-6 sm:px-6 lg:px-10 lg:py-8">
          <ServerDown />
          <Outlet />
        </div>
      </main>
    </div>
  );
}

export interface Crumb {
  to: string;
  label: string;
}

export function PageHeader({
  title,
  description,
  actions,
  crumbs,
  here,
  children,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  /** The pages above this one; the title is the last step. */
  crumbs?: Crumb[];
  /** The last breadcrumb, when the title is not plain text. */
  here?: string;
  children?: ReactNode;
}) {
  return (
    <header className="mb-6 grid gap-3">
      {crumbs?.length ? (
        <nav aria-label="Breadcrumb">
          <ol className="flex min-w-0 flex-wrap items-center gap-1 text-sm text-muted-foreground">
            {crumbs.map((crumb) => (
              <li key={crumb.to} className="flex min-w-0 items-center gap-1">
                <Link to={crumb.to} className="max-w-[24ch] truncate rounded-sm hover:text-foreground hover:underline">
                  {crumb.label}
                </Link>
                <ChevronRight aria-hidden className="size-3.5 shrink-0 opacity-60" />
              </li>
            ))}
            <li aria-current="page" className="max-w-[32ch] truncate text-foreground/80">
              {here ?? (typeof title === "string" ? title : null)}
            </li>
          </ol>
        </nav>
      ) : null}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="grid min-w-0 gap-1">
          <h1 className="text-xl font-bold tracking-tight break-words">{title}</h1>
          {description ? <div className="max-w-[70ch] text-[0.9375rem] text-muted-foreground">{description}</div> : null}
        </div>
        {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
      {children}
    </header>
  );
}
