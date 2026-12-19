import { SeverityMark } from "@/components/marks";
import { kindName } from "@/lib/format";
import { findingSeverity, findingSummary } from "@/lib/summary";
import { cn } from "@/lib/utils";

/** What a finding says: its kind, a line built from its data, and where it came from. */
export function FindingLine({
  kind,
  data,
  source,
  after,
  className,
}: {
  kind: string;
  data: Record<string, unknown>;
  source?: string;
  /** Text added after the source, such as when the finding was fetched. */
  after?: string;
  className?: string;
}) {
  const summary = findingSummary(kind, data);
  const severity = findingSeverity(data);
  return (
    <span className={cn("grid min-w-0 gap-0.5", className)}>
      <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="font-medium">{kindName(kind)}</span>
        {severity ? <SeverityMark value={severity} /> : null}
      </span>
      {summary ? (
        <span className="line-clamp-2 text-[0.8125rem] [overflow-wrap:anywhere]" title={summary}>
          {summary}
        </span>
      ) : null}
      {source ? (
        <span className="text-xs text-muted-foreground">
          from {source}
          {after ? `, ${after}` : ""}
        </span>
      ) : null}
    </span>
  );
}
