import {
  AtSign,
  Building2,
  Circle,
  FileBadge,
  Globe,
  Link2,
  Mail,
  Network,
  Server,
  UserRound,
  Waypoints,
  type LucideIcon,
} from "lucide-react";
import { Link } from "react-router";

import type { Confidence } from "@/lib/api";
import { OUTCOME_NAMES, typeName } from "@/lib/format";
import type { Severity } from "@/lib/summary";
import { cn } from "@/lib/utils";

/** Each entity type has its own icon, so types are told apart without color. */
export const TYPE_ICONS: Record<string, LucideIcon> = {
  domain: Globe,
  host: Server,
  ip: Network,
  asn: Waypoints,
  certificate: FileBadge,
  organization: Building2,
  email: Mail,
  username: AtSign,
  account: UserRound,
  url: Link2,
};

export function typeIcon(type: string): LucideIcon {
  return TYPE_ICONS[type] ?? Circle;
}

const LEVEL: Record<Confidence, number> = { weak: 1, likely: 2, confirmed: 3 };
const LEVEL_COLOR: Record<Confidence, string> = {
  confirmed: "bg-confirmed",
  likely: "bg-likely",
  weak: "bg-weak",
};

/** Three rising bars: how much evidence stands behind a finding. */
export function ConfidenceMark({
  value,
  reason,
  showLabel = true,
  className,
}: {
  value: Confidence;
  reason?: string;
  showLabel?: boolean;
  className?: string;
}) {
  const level = LEVEL[value] ?? 0;
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-xs font-medium", className)} title={reason}>
      <span aria-hidden className="inline-flex h-3 items-end gap-[2px]">
        {[1, 2, 3].map((step) => (
          <span
            key={step}
            className={cn(
              "w-[3px] rounded-[1px]",
              step <= level ? LEVEL_COLOR[value] : "bg-border",
              step === 1 ? "h-1.5" : step === 2 ? "h-2.5" : "h-3",
            )}
          />
        ))}
      </span>
      {showLabel ? <span>{value}</span> : <span className="sr-only">{value}</span>}
    </span>
  );
}

// Filled for an answer, hollow for no answer; lightness tells them apart further.
const OUTCOME_COLOR: Record<string, string> = {
  found: "bg-found",
  not_found: "bg-not-found",
  blocked: "border-[1.5px] border-blocked",
  unknown: "border-[1.5px] border-dashed border-unknown",
  error: "bg-error",
  skipped: "border border-skipped",
};

const OUTCOME_BAR: Record<string, string> = {
  found: "bg-found",
  not_found: "bg-not-found",
  blocked: "bg-blocked/60",
  unknown: "bg-unknown/50",
  error: "bg-error",
  skipped: "bg-skipped",
};

export const OUTCOME_ORDER = ["found", "not_found", "blocked", "unknown", "error", "skipped"];

export function OutcomeDot({ outcome, className }: { outcome: string; className?: string }) {
  return (
    <span
      aria-hidden
      className={cn("inline-block size-2 shrink-0 rounded-full", OUTCOME_COLOR[outcome] ?? "bg-muted-foreground", className)}
    />
  );
}

export function OutcomeLabel({ outcome }: { outcome: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <OutcomeDot outcome={outcome} />
      {OUTCOME_NAMES[outcome] ?? outcome}
    </span>
  );
}

/** A proportion bar with its own legend, so the colors are never the only cue. */
export function OutcomeBar({ outcomes, className }: { outcomes: Record<string, number>; className?: string }) {
  const entries = OUTCOME_ORDER.filter((name) => (outcomes[name] ?? 0) > 0).map(
    (name) => [name, outcomes[name] ?? 0] as const,
  );
  const extra = Object.entries(outcomes).filter(([name, n]) => !OUTCOME_ORDER.includes(name) && n > 0);
  const all = [...entries, ...extra];
  const total = all.reduce((sum, [, n]) => sum + n, 0);
  if (total === 0) return <p className="text-sm text-muted-foreground">No source calls yet.</p>;
  return (
    <div className={cn("grid gap-2", className)}>
      <div className="animate-grow-x flex h-2 w-full gap-px overflow-hidden rounded-full bg-muted" aria-hidden>
        {all.map(([name, n]) => (
          <span
            key={name}
            className={OUTCOME_BAR[name] ?? "bg-muted-foreground"}
            style={{ width: `${(n / total) * 100}%` }}
          />
        ))}
      </div>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        {all.map(([name, n]) => (
          <li key={name} className="inline-flex items-center gap-1.5">
            <OutcomeDot outcome={name} />
            <span className="tabular-nums font-medium">{n.toLocaleString()}</span>
            <span className="text-muted-foreground">{OUTCOME_NAMES[name] ?? name}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function TypeSwatch({ type, className }: { type: string; className?: string }) {
  const Icon = typeIcon(type);
  return <Icon aria-hidden strokeWidth={2} className={cn("size-3.5 shrink-0 text-muted-foreground", className)} />;
}

/** An entity as "type value", the value in the mono face because it is an identifier. */
export function EntityLabel({
  type,
  value,
  to,
  className,
}: {
  type: string;
  value: string;
  to?: string;
  className?: string;
}) {
  const body = (
    <>
      <TypeSwatch type={type} />
      <span className="text-muted-foreground">{typeName(type)}</span>
      <span className="min-w-0 break-words font-mono text-[0.8125rem] text-foreground">{value}</span>
    </>
  );
  const classes = cn("inline-flex min-w-0 items-baseline gap-1.5 text-sm [&>svg:first-child]:translate-y-[2px]", className);
  return to ? (
    <Link to={to} className={cn(classes, "rounded-sm hover:[&>span:last-child]:underline")}>
      {body}
    </Link>
  ) : (
    <span className={classes}>{body}</span>
  );
}

export function RunStatus({ status }: { status: string }) {
  const mark =
    status === "completed"
      ? "bg-found"
      : status === "running"
        ? "bg-foreground animate-pulse"
        : status === "partial"
          ? "border-[1.5px] border-likely"
          : status === "interrupted" || status === "failed"
            ? "bg-error"
            : "bg-muted-foreground";
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-sm">
      <span aria-hidden className={cn("size-2 rounded-full", mark)} />
      {status}
    </span>
  );
}

const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "border-error bg-error/15 text-foreground",
  high: "border-error/70 text-foreground",
  medium: "border-foreground/40 text-foreground",
  low: "border-border text-muted-foreground",
  info: "border-border border-dashed text-muted-foreground",
};

/** The severity a detection template gave its match. It rates the template, not the evidence. */
export function SeverityMark({ value, className }: { value: Severity; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center rounded-sm border px-1.5 text-[0.6875rem] leading-none font-medium",
        SEVERITY_STYLE[value],
        className,
      )}
      title={`Severity the detection template gives: ${value}`}
    >
      {value}
    </span>
  );
}
