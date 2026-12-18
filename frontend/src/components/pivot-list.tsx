import { ExternalLink } from "lucide-react";

import type { Pivot } from "@/lib/api";
import { safeHref } from "@/lib/format";

/** Links to look the value up elsewhere. Opening one sends the value to that site. */
const CATEGORY_NAMES: Record<string, string> = { dns: "DNS" };

function categoryName(category: string): string {
  return CATEGORY_NAMES[category] ?? category.charAt(0).toUpperCase() + category.slice(1);
}

export function PivotList({ pivots, note }: { pivots: Pivot[]; note: string }) {
  const groups = new Map<string, Pivot[]>();
  for (const pivot of pivots) {
    if (!groups.has(pivot.category)) groups.set(pivot.category, []);
    groups.get(pivot.category)!.push(pivot);
  }
  return (
    <div className="grid gap-4">
      <p className="text-sm text-muted-foreground">{note}</p>
      {[...groups.entries()].map(([category, items]) => (
        <section key={category} className="grid gap-1.5">
          <h3 className="text-sm font-bold">{categoryName(category)}</h3>
          <ul className="flex flex-wrap gap-1.5">
            {items.map((pivot) => {
              const href = safeHref(pivot.url);
              return href ? (
                <li key={pivot.url}>
                  <a
                    href={href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 rounded-md border bg-card px-2.5 py-1 text-sm hover:border-primary/50 hover:bg-accent"
                  >
                    {pivot.name}
                    <ExternalLink aria-hidden className="size-3 text-muted-foreground" />
                  </a>
                </li>
              ) : null;
            })}
          </ul>
        </section>
      ))}
    </div>
  );
}
