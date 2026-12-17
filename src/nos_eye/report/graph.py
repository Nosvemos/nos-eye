"""The relation graph: nodes, edges, a fixed layout, and an SVG drawing.

The drawing is plain SVG with no script, so it works in a single offline HTML
file under a strict Content Security Policy. Every label is escaped.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from html import escape

from pydantic import JsonValue

MAX_NODES = 150
RING = 150.0
MARGIN = 160.0
LABEL_LENGTH = 34

# Colors chosen to stay distinguishable with common color blindness (Okabe-Ito).
TYPE_COLORS = {
    "domain": "#0072B2",
    "host": "#56B4E9",
    "ip": "#E69F00",
    "asn": "#D55E00",
    "certificate": "#009E73",
    "organization": "#CC79A7",
    "email": "#F0E442",
    "username": "#AA4499",
    "account": "#999999",
    "url": "#7F7F7F",
}


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    type: str
    inferred: bool


@dataclass
class Graph:
    nodes: list[str] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    dropped: int = 0

    def to_json(self) -> dict[str, JsonValue]:
        return {
            "nodes": [{"id": node, "type": node_type(node)} for node in self.nodes],
            "edges": [
                {"from": edge.src, "to": edge.dst, "type": edge.type, "inferred": edge.inferred}
                for edge in self.edges
            ],
            "dropped_nodes": self.dropped,
        }

    @classmethod
    def from_json(cls, data: object) -> Graph:
        """Read back what :meth:`to_json` wrote; anything malformed is skipped."""
        graph = cls()
        if not isinstance(data, dict):
            return graph
        for node in data.get("nodes") or []:
            if isinstance(node, dict) and isinstance(node.get("id"), str):
                graph.nodes.append(node["id"])
        known = set(graph.nodes)
        for edge in data.get("edges") or []:
            if not isinstance(edge, dict):
                continue
            src, dst = edge.get("from"), edge.get("to")
            if src in known and dst in known:
                graph.edges.append(
                    Edge(str(src), str(dst), str(edge.get("type")), bool(edge.get("inferred")))
                )
        dropped = data.get("dropped_nodes")
        graph.dropped = dropped if isinstance(dropped, int) else 0
        return graph


def node_type(node: str) -> str:
    return node.partition(":")[0]


def build_graph(
    relations: Iterable[tuple[str, str, str]],
    inferred: Iterable[tuple[str, Sequence[str], str]],
    max_nodes: int = MAX_NODES,
) -> Graph:
    """Nodes and edges from stored relations and inferred groups.

    An inferred group of more than two members is drawn as a star through its
    ``via`` node when that node exists, otherwise as a chain, so a group of n
    members adds n - 1 edges instead of n squared.
    """
    edges: list[Edge] = []
    seen: set[tuple[str, str, str]] = set()

    def add(src: str, dst: str, type_: str, is_inferred: bool) -> None:
        key = (min(src, dst), max(src, dst), type_)
        if src != dst and key not in seen:
            seen.add(key)
            edges.append(Edge(src, dst, type_, is_inferred))

    for src, dst, type_ in relations:
        add(src, dst, type_, False)
    for rule, members, via in inferred:
        if len(members) < 2:
            continue
        hub = via if ":" in via else members[0]
        for member in members:
            if member != hub:
                add(hub, member, rule, True)

    degree: Counter[str] = Counter()
    for edge in edges:
        degree[edge.src] += 1
        degree[edge.dst] += 1
    ranked = sorted(degree, key=lambda node: (-degree[node], node))
    kept = set(ranked[:max_nodes])
    return Graph(
        nodes=sorted(kept),
        edges=[edge for edge in edges if edge.src in kept and edge.dst in kept],
        dropped=max(0, len(ranked) - max_nodes),
    )


def layout(graph: Graph) -> dict[str, tuple[float, float]]:
    """Rings around the best-connected node, by distance from it.

    Deterministic: the same graph always gets the same drawing. Nodes not
    connected to the center go on an outer ring.
    """
    if not graph.nodes:
        return {}
    neighbors: dict[str, set[str]] = defaultdict(set)
    for edge in graph.edges:
        neighbors[edge.src].add(edge.dst)
        neighbors[edge.dst].add(edge.src)
    center = min(graph.nodes, key=lambda node: (-len(neighbors[node]), node))
    distance = {center: 0}
    queue = deque([center])
    while queue:
        node = queue.popleft()
        for other in sorted(neighbors[node]):
            if other not in distance:
                distance[other] = distance[node] + 1
                queue.append(other)
    outer = max(distance.values()) + 1
    for node in graph.nodes:
        distance.setdefault(node, outer)

    rings: dict[int, list[str]] = defaultdict(list)
    for node in graph.nodes:
        rings[distance[node]].append(node)
    angle: dict[str, float] = {center: 0.0}
    position: dict[str, tuple[float, float]] = {center: (0.0, 0.0)}
    for ring in sorted(rings):
        if ring == 0:
            continue

        def parent_angle(node: str, ring: int = ring) -> tuple[float, str]:
            parents = [angle[p] for p in neighbors[node] if distance.get(p) == ring - 1]
            return (sum(parents) / len(parents) if parents else math.tau, node)

        members = sorted(rings[ring], key=parent_angle)
        # Wider rings when they hold many nodes, so labels do not pile up.
        radius = max(RING * ring, len(members) * 22 / math.tau)
        for index, node in enumerate(members):
            theta = math.tau * index / len(members)
            angle[node] = theta
            position[node] = (radius * math.cos(theta), radius * math.sin(theta))
    return position


def _short(text: str) -> str:
    return text if len(text) <= LABEL_LENGTH else text[: LABEL_LENGTH - 1] + "…"


def render_svg(graph: Graph) -> str:
    """The graph as an SVG element. All text is escaped."""
    if not graph.nodes:
        return ""
    position = layout(graph)
    xs = [x for x, _ in position.values()]
    ys = [y for _, y in position.values()]
    left, top = min(xs) - MARGIN, min(ys) - MARGIN / 2
    width = max(xs) - min(xs) + 2 * MARGIN
    height = max(ys) - min(ys) + MARGIN
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" role="img" class="graph" '
        f'viewBox="{left:.0f} {top:.0f} {width:.0f} {height:.0f}" '
        f'aria-label="Relation graph with {len(graph.nodes)} nodes and {len(graph.edges)} edges">'
    ]
    for edge in graph.edges:
        x1, y1 = position[edge.src]
        x2, y2 = position[edge.dst]
        style = ' stroke-dasharray="6 4" class="inferred"' if edge.inferred else ""
        parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}"{style}>'
            f"<title>{escape(edge.src)} → {escape(edge.dst)}: {escape(edge.type)}</title>"
            "</line>"
        )
    for node in graph.nodes:
        x, y = position[node]
        color = TYPE_COLORS.get(node_type(node), "#7F7F7F")
        _, _, value = node.partition(":")
        parts.append(
            f'<g><circle cx="{x:.1f}" cy="{y:.1f}" r="7" fill="{color}">'
            f"<title>{escape(node)}</title></circle>"
            f'<text x="{x + 10:.1f}" y="{y + 4:.1f}">{escape(_short(value))}</text></g>'
        )
    parts.append("</svg>")
    return "".join(parts)


def legend() -> list[tuple[str, str]]:
    return sorted(TYPE_COLORS.items())
