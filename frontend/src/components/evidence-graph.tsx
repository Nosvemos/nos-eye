import { Maximize2, Minus, Plus } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import { Link } from "react-router";

import { TypeSwatch, typeIcon } from "@/components/marks";
import { Button } from "@/components/ui/button";
import type { GraphData } from "@/lib/api";
import { typeName } from "@/lib/format";
import { cn } from "@/lib/utils";

type Box = { x: number; y: number; w: number; h: number };
type Point = { x: number; y: number };
type Drag =
  | { kind: "pan"; start: Point; box: Box; moved: boolean }
  | { kind: "node"; id: string; start: Point; origin: Point; moved: boolean };

const MARGIN = 90;
const LABEL = 24;

function short(text: string): string {
  if (text.length <= LABEL) return text;
  // Fingerprints and long names are told apart by both ends.
  const half = Math.floor((LABEL - 1) / 2);
  return `${text.slice(0, half)}…${text.slice(-half)}`;
}

function fit(points: Point[]): Box {
  if (!points.length) return { x: -200, y: -150, w: 400, h: 300 };
  const xs = points.map((p) => p.x);
  const ys = points.map((p) => p.y);
  const left = Math.min(...xs) - MARGIN;
  const top = Math.min(...ys) - MARGIN / 1.5;
  return {
    x: left,
    y: top,
    w: Math.max(Math.max(...xs) - left + MARGIN, 320),
    h: Math.max(Math.max(...ys) - top + MARGIN / 1.5, 240),
  };
}

function radius(degree: number): number {
  return 9 + Math.min(Math.sqrt(degree) * 2.2, 12);
}

/**
 * Moves nodes apart until no node or its label covers another. The server's
 * layout places linked nodes close together, and in a dense case (many IP
 * addresses for one domain) their labels would print over each other.
 */
function relax(data: GraphData): Record<string, Point> {
  const degree = new Map<string, number>();
  for (const edge of data.edges) {
    degree.set(edge.from, (degree.get(edge.from) ?? 0) + 1);
    degree.set(edge.to, (degree.get(edge.to) ?? 0) + 1);
  }
  const many = data.nodes.length > 20;
  const items = data.nodes.map((node) => {
    const links = degree.get(node.id) ?? 0;
    const r = radius(links);
    // Room for the label only where one shows without hovering (see showLabel below).
    // 11px monospace is about 6.7px a character; the label sits under the circle.
    const labeled = links >= 3 || (!many && node.type !== "certificate");
    const w = labeled ? Math.max(2 * r + 10, short(node.value).length * 6.7 + 12) : 2 * r + 12;
    return { id: node.id, x: node.x, y: node.y, w, top: -r - 4, bottom: labeled ? r + 22 : r + 6 };
  });
  for (let round = 0; round < 160; round++) {
    let moved = false;
    for (let i = 0; i < items.length; i++) {
      for (let j = i + 1; j < items.length; j++) {
        const a = items[i]!;
        const b = items[j]!;
        const dx = b.x - a.x;
        const ay = a.y + (a.top + a.bottom) / 2;
        const by = b.y + (b.top + b.bottom) / 2;
        const dy = by - ay;
        const overX = (a.w + b.w) / 2 - Math.abs(dx);
        const overY = (a.bottom - a.top + b.bottom - b.top) / 2 - Math.abs(dy);
        if (overX <= 0 || overY <= 0) continue;
        moved = true;
        // Push along the axis that needs the shorter move; equal points part by index.
        if (overY <= overX) {
          const step = (overY / 2 + 0.5) * (dy === 0 ? (i % 2 ? 1 : -1) : Math.sign(dy));
          a.y -= step;
          b.y += step;
        } else {
          const step = (overX / 2 + 0.5) * (dx === 0 ? (i % 2 ? 1 : -1) : Math.sign(dx));
          a.x -= step;
          b.x += step;
        }
      }
    }
    if (!moved) break;
  }
  return Object.fromEntries(items.map((item) => [item.id, { x: item.x, y: item.y }]));
}

/**
 * The case's entities and links. Drag the background to pan, drag a node to
 * move it, Ctrl or Cmd with the wheel (or the buttons) to zoom. Nodes are
 * buttons in the tab order; the Entities tab lists the same data as a table.
 */
export function EvidenceGraph({ data, caseId }: { data: GraphData; caseId: number }) {
  const svg = useRef<SVGSVGElement>(null);
  const layout = useMemo(() => relax(data), [data]);
  const home = useMemo(() => fit(Object.values(layout)), [layout]);
  const [positions, setPositions] = useState<Record<string, Point>>(layout);
  const [box, setBox] = useState<Box>(home);
  const [hover, setHover] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const drag = useRef<Drag | null>(null);

  useEffect(() => {
    setPositions(layout);
    setBox(home);
    setSelected(null);
  }, [layout, home]);

  const neighbors = useMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const edge of data.edges) {
      if (!map.has(edge.from)) map.set(edge.from, new Set());
      if (!map.has(edge.to)) map.set(edge.to, new Set());
      map.get(edge.from)!.add(edge.to);
      map.get(edge.to)!.add(edge.from);
    }
    return map;
  }, [data.edges]);

  const visible = useMemo(() => data.nodes.filter((n) => !hidden.has(n.type)), [data.nodes, hidden]);
  const shown = useMemo(() => new Set(visible.map((n) => n.id)), [visible]);
  const focus = hover ?? selected;
  const near = useMemo(() => {
    if (!focus) return null;
    const set = new Set(neighbors.get(focus) ?? []);
    set.add(focus);
    return set;
  }, [focus, neighbors]);
  // Keep in step with relax(), which leaves room only for the labels shown here.
  const manyNodes = visible.length > 20;

  const scale = useCallback(() => {
    const rect = svg.current?.getBoundingClientRect();
    return rect && rect.width ? box.w / rect.width : 1;
  }, [box.w]);

  const zoom = useCallback((factor: number, at?: Point) => {
    setBox((b) => {
      const w = Math.min(Math.max(b.w * factor, 120), 12000);
      const h = (b.h * w) / b.w;
      const cx = at ? at.x : b.x + b.w / 2;
      const cy = at ? at.y : b.y + b.h / 2;
      return { x: cx - ((cx - b.x) * w) / b.w, y: cy - ((cy - b.y) * h) / b.h, w, h };
    });
  }, []);

  useEffect(() => {
    const element = svg.current;
    if (!element) return;
    function onWheel(event: WheelEvent) {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      const rect = element!.getBoundingClientRect();
      const at = {
        x: box.x + ((event.clientX - rect.left) / rect.width) * box.w,
        y: box.y + ((event.clientY - rect.top) / rect.height) * box.h,
      };
      zoom(event.deltaY > 0 ? 1.15 : 1 / 1.15, at);
    }
    element.addEventListener("wheel", onWheel, { passive: false });
    return () => element.removeEventListener("wheel", onWheel);
  }, [box, zoom]);

  function down(event: ReactPointerEvent, id?: string) {
    if (event.button !== 0) return;
    event.stopPropagation();
    (event.currentTarget as Element).setPointerCapture?.(event.pointerId);
    const start = { x: event.clientX, y: event.clientY };
    drag.current = id
      ? { kind: "node", id, start, origin: positions[id] ?? { x: 0, y: 0 }, moved: false }
      : { kind: "pan", start, box, moved: false };
  }

  function move(event: ReactPointerEvent) {
    const current = drag.current;
    if (!current) return;
    const k = scale();
    const dx = (event.clientX - current.start.x) * k;
    const dy = (event.clientY - current.start.y) * k;
    if (Math.abs(dx) + Math.abs(dy) > 2 * k) current.moved = true;
    if (current.kind === "pan") {
      setBox({ ...current.box, x: current.box.x - dx, y: current.box.y - dy });
    } else {
      setPositions((p) => ({ ...p, [current.id]: { x: current.origin.x + dx, y: current.origin.y + dy } }));
    }
  }

  function up() {
    const current = drag.current;
    drag.current = null;
    if (!current) return;
    if (current.kind === "node" && !current.moved) setSelected((s) => (s === current.id ? null : current.id));
    if (current.kind === "pan" && !current.moved) setSelected(null);
  }

  const types = data.legend.filter((item) => data.nodes.some((n) => n.type === item.type));
  const chosen = data.nodes.find((n) => n.id === selected);
  const chosenLinks = chosen
    ? data.edges.filter((e) => e.from === chosen.id || e.to === chosen.id)
    : [];

  return (
    <div className="grid gap-3 lg:grid-cols-[1fr_18rem]">
      <div className="relative overflow-hidden rounded-lg border bg-card bg-[radial-gradient(ellipse_at_50%_42%,rgb(255_255_255/0.05),transparent_62%)]">
        <div className="absolute top-3 left-3 z-10 flex flex-wrap gap-1.5" role="group" aria-label="Show or hide entity types">
          {types.map((item) => {
            const off = hidden.has(item.type);
            return (
              <button
                key={item.type}
                type="button"
                aria-pressed={!off}
                onClick={() =>
                  setHidden((h) => {
                    const next = new Set(h);
                    if (off) next.delete(item.type);
                    else next.add(item.type);
                    return next;
                  })
                }
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-full border bg-card/90 px-2 py-0.5 text-xs backdrop-blur transition-opacity",
                  off && "opacity-45 [&>span:last-child]:line-through",
                )}
              >
                <TypeSwatch type={item.type} />
                <span>{typeName(item.type)}</span>
              </button>
            );
          })}
        </div>
        <div className="absolute right-3 bottom-3 z-10 flex gap-1">
          <Button variant="outline" size="icon" className="size-8" aria-label="Zoom in" onClick={() => zoom(1 / 1.3)}>
            <Plus />
          </Button>
          <Button variant="outline" size="icon" className="size-8" aria-label="Zoom out" onClick={() => zoom(1.3)}>
            <Minus />
          </Button>
          <Button variant="outline" size="icon" className="size-8" aria-label="Fit the graph" onClick={() => setBox(home)}>
            <Maximize2 />
          </Button>
        </div>
        <p className="pointer-events-none absolute bottom-3 left-3 z-10 hidden text-xs text-muted-foreground sm:block">
          Drag to move. Ctrl and scroll to zoom.
        </p>
        <svg
          ref={svg}
          role="group"
          aria-label={`Graph of ${data.nodes.length} entities and ${data.edges.length} links`}
          viewBox={`${box.x} ${box.y} ${box.w} ${box.h}`}
          className="block h-[min(68vh,40rem)] min-h-[22rem] w-full touch-none select-none cursor-grab active:cursor-grabbing"
          onPointerDown={(event) => down(event)}
          onPointerMove={move}
          onPointerUp={up}
          onPointerCancel={() => (drag.current = null)}
        >
          <defs>
            <pattern id="graph-grid" width="40" height="40" patternUnits="userSpaceOnUse">
              <circle cx="1" cy="1" r="1" className="fill-border" />
            </pattern>
          </defs>
          {/* Wider than the view box, which the element's aspect ratio can show past. */}
          <rect x={box.x - box.w * 2} y={box.y - box.h * 2} width={box.w * 5} height={box.h * 5} fill="url(#graph-grid)" />
          <g>
            {data.edges.map((edge, index) => {
              const a = positions[edge.from];
              const b = positions[edge.to];
              if (!a || !b || !shown.has(edge.from) || !shown.has(edge.to)) return null;
              const lit = near ? near.has(edge.from) && near.has(edge.to) && (edge.from === focus || edge.to === focus) : false;
              // Recorded links draw themselves in; inferred ones, dashed, fade in after.
              const delay = `${Math.min(120 + index * 6, 700)}ms`;
              return (
                <line
                  key={index}
                  x1={a.x}
                  y1={a.y}
                  x2={b.x}
                  y2={b.y}
                  pathLength={edge.inferred ? undefined : 1}
                  strokeWidth={lit ? 2 : 1.1}
                  strokeDasharray={edge.inferred ? "5 4" : undefined}
                  style={{ animationDelay: delay }}
                  className={cn(
                    "transition-[opacity,stroke] duration-200",
                    edge.inferred ? "animate-fade" : "animate-draw",
                    lit ? "stroke-foreground" : edge.inferred ? "stroke-muted-foreground/70" : "stroke-foreground/22",
                    near && !lit && "opacity-15",
                  )}
                >
                  <title>{`${edge.type}${edge.inferred ? " (inferred)" : ""}`}</title>
                </line>
              );
            })}
          </g>
          <g>
            {visible.map((node, index) => {
              const p = positions[node.id];
              if (!p) return null;
              const degree = neighbors.get(node.id)?.size ?? 0;
              const r = radius(degree);
              const Icon = typeIcon(node.type);
              const icon = Math.max(r * 1.05, 10);
              const dim = near ? !near.has(node.id) : false;
              const isSelected = selected === node.id;
              // While a node is hovered only its neighborhood is named (only its hubs, in a
              // large one); otherwise hubs
              // are, and in a small graph everything but certificate fingerprints.
              const showLabel = near
                ? isSelected ||
                  node.id === focus ||
                  (near.has(node.id) && (near.size <= 12 || degree >= 3))
                : isSelected || degree >= 3 || (!manyNodes && node.type !== "certificate");
              return (
                <g
                  key={node.id}
                  transform={`translate(${p.x} ${p.y})`}
                  tabIndex={0}
                  role="button"
                  aria-pressed={isSelected}
                  aria-label={`${typeName(node.type)} ${node.value}, ${degree} links`}
                  className={cn("cursor-pointer outline-none transition-opacity [&:focus-visible_circle.ring]:opacity-100", dim && "opacity-25")}
                  onPointerDown={(event) => down(event, node.id)}
                  onPointerEnter={() => setHover(node.id)}
                  onPointerLeave={() => setHover((h) => (h === node.id ? null : h))}
                  onFocus={() => setHover(node.id)}
                  onBlur={() => setHover((h) => (h === node.id ? null : h))}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      setSelected((s) => (s === node.id ? null : node.id));
                    }
                  }}
                >
                  <g className="animate-pop" style={{ animationDelay: `${Math.min(index * 14, 650)}ms` }}>
                    {isSelected ? (
                      <>
                        <circle r={r + 9} className="fill-foreground/10" />
                        <circle r={r + 2} className="animate-pulse-ring fill-none stroke-foreground" strokeWidth={1.5} />
                      </>
                    ) : null}
                    <circle r={r + 4} className="ring fill-none stroke-ring opacity-0" strokeWidth={2} />
                    <circle
                      r={r}
                      strokeWidth={1.5}
                      className={cn(
                        "transition-colors duration-200",
                        isSelected
                          ? "fill-foreground stroke-foreground"
                          : near?.has(node.id) && focus
                            ? "fill-accent stroke-foreground"
                            : degree >= 3
                              ? "fill-secondary stroke-foreground/60"
                              : "fill-secondary stroke-foreground/25",
                      )}
                    />
                    <Icon
                      x={-icon / 2}
                      y={-icon / 2}
                      width={icon}
                      height={icon}
                      strokeWidth={2}
                      aria-hidden
                      className={cn("pointer-events-none", isSelected ? "text-background" : "text-foreground/85")}
                    />
                  </g>
                  {showLabel ? (
                    <text
                      y={r + 14}
                      textAnchor="middle"
                      className="fill-foreground font-mono text-[11px] [paint-order:stroke] [stroke:var(--card)] [stroke-width:4px] [stroke-linejoin:round]"
                    >
                      {short(node.value)}
                    </text>
                  ) : null}
                </g>
              );
            })}
          </g>
        </svg>
      </div>
      <aside className="rounded-lg border bg-card p-4" aria-live="polite">
        {chosen ? (
          <div className="grid gap-3">
            <div className="grid gap-1">
              <p className="flex items-center gap-1.5 text-sm text-muted-foreground">
                <TypeSwatch type={chosen.type} />
                {typeName(chosen.type)}
              </p>
              <p className="font-mono text-[0.9375rem] break-all">{chosen.value}</p>
            </div>
            {chosen.entity !== null ? (
              <Button asChild size="sm" className="w-fit">
                <Link to={`/cases/${caseId}/entities/${chosen.entity}`}>Open entity</Link>
              </Button>
            ) : null}
            <div className="grid min-w-0 gap-1.5">
              <p className="text-sm font-bold">
                {chosenLinks.length === 1 ? "1 link" : `${chosenLinks.length} links`}
              </p>
              <ul className="grid max-h-80 min-w-0 grid-cols-1 gap-1 overflow-x-hidden overflow-y-auto pr-1 text-sm">
                {chosenLinks.map((edge, index) => {
                  const other = edge.from === chosen.id ? edge.to : edge.from;
                  const node = data.nodes.find((n) => n.id === other);
                  return (
                    <li key={index} className="min-w-0">
                      <button
                        type="button"
                        onClick={() => setSelected(other)}
                        className="grid w-full min-w-0 gap-0.5 rounded-md px-2 py-1 text-left hover:bg-accent"
                      >
                        <span className="text-xs text-muted-foreground">
                          {edge.type.replace(/_/g, " ")}
                          {edge.inferred ? ", inferred" : ""}
                        </span>
                        <span className="flex min-w-0 items-center gap-1.5">
                          <TypeSwatch type={node?.type ?? ""} />
                          <span className="truncate font-mono text-[0.8125rem]">{node?.value ?? other}</span>
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          </div>
        ) : (
          <div className="grid gap-3 text-sm">
            <p className="font-bold">Select a node</p>
            <p className="text-muted-foreground">
              Click or press Enter on a node to see its links. Hovering lights up its neighbors.
            </p>
            <ul className="grid gap-2" aria-label="Line styles">
              <li className="flex items-center gap-2">
                <svg aria-hidden width="28" height="6">
                  <line x1="0" y1="3" x2="28" y2="3" strokeWidth="1.5" className="stroke-foreground/60" />
                </svg>
                Recorded link
              </li>
              <li className="flex items-center gap-2">
                <svg aria-hidden width="28" height="6">
                  <line x1="0" y1="3" x2="28" y2="3" strokeWidth="1.5" strokeDasharray="5 4" className="stroke-muted-foreground" />
                </svg>
                Inferred by a rule, check the evidence
              </li>
            </ul>
            {data.dropped > 0 ? (
              <p className="text-muted-foreground">
                {data.dropped} entities with the fewest links are left out to keep the graph readable. The Entities tab
                lists them all.
              </p>
            ) : null}
          </div>
        )}
      </aside>
    </div>
  );
}
