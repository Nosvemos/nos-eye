import { AlertTriangle } from "lucide-react";
import { useRouteError } from "react-router";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

/** Shown in place of a page that could not be loaded or drawn. */
export function RouteError() {
  const error = useRouteError();
  const detail = error instanceof Error ? error.message : "";
  return (
    <main className="mx-auto grid min-h-screen max-w-xl content-center gap-4 bg-background p-6 text-foreground">
      <Alert variant="destructive">
        <AlertTriangle />
        <AlertTitle>This page could not be shown</AlertTitle>
        <AlertDescription>
          <p>
            Check that `nos-eye web` is still running, then load the page again. Nothing in the database was changed.
          </p>
          {detail ? <p className="mt-1 break-words text-xs opacity-80">{detail}</p> : null}
          <div className="mt-2 flex flex-wrap gap-2">
            <Button variant="outline" size="sm" className="w-fit text-foreground" onClick={() => window.location.reload()}>
              Load again
            </Button>
            <Button asChild variant="outline" size="sm" className="w-fit text-foreground">
              <a href="/">Go to all cases</a>
            </Button>
          </div>
        </AlertDescription>
      </Alert>
    </main>
  );
}
