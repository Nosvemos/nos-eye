"""The relation graph: structure, layout, and escaping."""

from __future__ import annotations

from nos_eye.report.graph import Graph, build_graph, layout, render_svg


def test_stored_relations_become_edges() -> None:
    graph = build_graph([("domain:example.com", "ip:203.0.114.10", "resolves_to")], [])
    assert graph.nodes == ["domain:example.com", "ip:203.0.114.10"]
    assert [(e.src, e.dst, e.inferred) for e in graph.edges] == [
        ("domain:example.com", "ip:203.0.114.10", False)
    ]


def test_inferred_group_is_a_star_through_its_via_node() -> None:
    members = ["host:a.example.com", "host:b.example.com", "host:c.example.com"]
    graph = build_graph([], [("shared_ip", members, "ip:203.0.114.10")])
    assert len(graph.edges) == 3
    assert {edge.src for edge in graph.edges} == {"ip:203.0.114.10"}
    assert all(edge.inferred for edge in graph.edges)


def test_duplicate_edges_are_drawn_once() -> None:
    edges = [("host:a.example.com", "ip:203.0.114.10", "resolves_to")] * 3
    assert len(build_graph(edges, []).edges) == 1


def test_large_graph_keeps_the_best_connected_nodes() -> None:
    edges = [("domain:example.com", f"host:h{n}.example.com", "named") for n in range(20)]
    graph = build_graph(edges, [], max_nodes=5)
    assert len(graph.nodes) == 5
    assert "domain:example.com" in graph.nodes
    assert graph.dropped == 16
    assert all(edge.src in graph.nodes and edge.dst in graph.nodes for edge in graph.edges)


def test_layout_is_deterministic_and_centered() -> None:
    edges = [("domain:example.com", f"host:h{n}.example.com", "named") for n in range(6)]
    edges.append(("host:x.example.org", "host:y.example.org", "named"))
    graph = build_graph(edges, [])
    first, second = layout(graph), layout(graph)
    assert first == second
    assert first["domain:example.com"] == (0.0, 0.0)
    assert set(first) == set(graph.nodes)


def test_svg_escapes_labels() -> None:
    graph = build_graph([("host:<script>alert(1)</script>", 'ip:"x"', "t<y>")], [])
    svg = render_svg(graph)
    assert "<script>" not in svg
    assert "&lt;script&gt;" in svg
    assert "&quot;x&quot;" in svg


def test_json_round_trip() -> None:
    graph = build_graph([("domain:example.com", "ip:203.0.114.10", "resolves_to")], [])
    again = Graph.from_json(graph.to_json())
    assert again.nodes == graph.nodes and again.edges == graph.edges
    assert Graph.from_json("nonsense").nodes == []


def test_empty_graph_draws_nothing() -> None:
    assert render_svg(Graph()) == ""
