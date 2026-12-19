import { AlertTriangle, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api";

export function Loading({ rows = 4 }: { rows?: number }) {
  return (
    <div className="grid gap-3" aria-busy="true" aria-live="polite">
      <span className="sr-only">Loading</span>
      <Skeleton className="h-8 w-1/3" />
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-12 w-full" />
      ))}
    </div>
  );
}

export function ErrorState({ error, retry }: { error: Error; retry?: () => void }) {
  const api = error instanceof ApiError;
  const title = api ? error.title : "The page could not load";
  const message = api ? error.message : "The nos-eye server did not answer. Check that `nos-eye web` is still running.";
  // Asking again does not help when the address itself is wrong.
  const missing = api && error.status === 404;
  const canRetry = retry && !(api && error.status >= 400 && error.status < 500);
  return (
    <Alert variant={missing ? "default" : "destructive"}>
      <AlertTriangle />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>
        <p>{message}</p>
        <div className="mt-2 flex flex-wrap gap-2">
          {canRetry ? (
            <Button variant="outline" size="sm" className="w-fit text-foreground" onClick={retry}>
              Try again
            </Button>
          ) : null}
          {missing ? (
            <Button asChild variant="outline" size="sm" className="w-fit text-foreground">
              <Link to="/">Go to all cases</Link>
            </Button>
          ) : null}
        </div>
      </AlertDescription>
    </Alert>
  );
}

/**
 * Above data that could not be refreshed, for example a case deleted in another tab.
 * A server that does not answer at all has its own notice in the layout.
 */
export function Stale({ error }: { error: Error | undefined }) {
  if (!(error instanceof ApiError)) return null;
  return (
    <Alert variant="destructive" className="mb-4">
      <AlertTriangle />
      <AlertTitle>This page could not be refreshed</AlertTitle>
      <AlertDescription>
        <p>{error.message} What is shown below is the last answer and may be out of date.</p>
      </AlertDescription>
    </Alert>
  );
}

export function FormError({ error }: { error: Error | undefined }) {
  if (!error) return null;
  return (
    <p role="alert" className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive">
      {error.message}
    </p>
  );
}

export function Empty({
  title,
  children,
  action,
  icon: Icon,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
  icon?: LucideIcon;
}) {
  return (
    <div className="grid justify-items-start gap-2 rounded-lg border border-dashed px-5 py-8">
      {Icon ? (
        <span className="mb-1 grid size-9 place-items-center rounded-md border bg-card">
          <Icon aria-hidden className="size-4 text-muted-foreground" />
        </span>
      ) : null}
      <p className="font-bold">{title}</p>
      {children ? <div className="max-w-[65ch] text-sm text-muted-foreground">{children}</div> : null}
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: ReactNode }) {
  return (
    <div className="grid gap-0.5">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="text-lg font-bold tabular-nums">{value}</dd>
      {hint ? <dd className="text-xs text-muted-foreground">{hint}</dd> : null}
    </div>
  );
}
