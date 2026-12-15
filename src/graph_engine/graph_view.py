"""Graph view-model helpers: turn the real NetworkX knowledge graph into an explorable payload.

No relationship is ever generated for visual effect. Every node and edge comes from
the persisted entities / relationships; "event nodes" are real telemetry rows linked
to the entities they involve.
"""

from __future__ import annotations

import math
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

import networkx as nx
import pandas as pd

NODE_COLORS = {
    "IP": "#ff6b6b",
    "Domain": "#ffa94d",
    "URL": "#b794f6",
    "User": "#22d3ee",
    "Email": "#60a5fa",
    "Hostname": "#34d399",
    "File": "#fbbf24",
    "Event": "#94a3b8",
}
ENTITY_COLUMNS = {
    "User": ["user_id"],
    "Email": ["email"],
    "IP": ["source_ip", "destination_ip"],
    "Domain": ["domain"],
    "URL": ["url"],
    "Hostname": ["hostname"],
    "File": ["file_path"],
}
REL_TEXT = {
    "RESOLVES_TO": "domain {s} resolved to IP {t}",
    "CONNECTED_TO": "{s} initiated a connection to {t}",
    "ACCESSED": "{s} accessed {t}",
    "CONTAINS": "{s} contains / references {t}",
    "AUTHENTICATED_FROM": "{s} authenticated from host {t}",
    "ASSOCIATED_WITH": "{s} is associated with {t}",
}


def build_graph(entities: Iterable[Dict[str, Any]], relationships: Iterable[Dict[str, Any]]) -> nx.Graph:
    """Rebuild the NetworkX graph from persisted entities / relationships (keeps every relationship type)."""
    g = nx.Graph()
    for e in entities:
        g.add_node(
            e["entity_id"], type=e["entity_type"], value=e["value"],
            occurrence_count=int(e.get("occurrence_count") or 1), risk_score=float(e.get("risk_score") or 0.0),
        )
    for r in relationships:
        u, v = r["source_entity"], r["target_entity"]
        if u not in g or v not in g:
            continue
        rel = {"source": u, "target": v, "type": r["relationship_type"], "evidence_count": int(r.get("evidence_count") or 1)}
        if g.has_edge(u, v):
            g.edges[u, v]["relations"].append(rel)
        else:
            g.add_edge(u, v, relations=[rel])
    for u, v, d in g.edges(data=True):
        d["evidence_count"] = sum(x["evidence_count"] for x in d["relations"])
        d["relationship_type"] = d["relations"][0]["type"]
    return g


def explain_relationship(src: str, tgt: str, rtype: str, evidence_count: int) -> str:
    """Plain-language explanation of one stored relationship."""
    s, t = src.split(":", 1)[-1], tgt.split(":", 1)[-1]
    base = REL_TEXT.get(rtype, "{s} is related to {t}").format(s=s, t=t)
    return f"{base} (observed in {evidence_count} event{'s' if evidence_count != 1 else ''})."


def node_size(risk: float, degree: int) -> float:
    """Grounded importance: detection risk (0-100) plus a graph-structure term (degree)."""
    return round(14.0 + 0.24 * float(risk) + 3.0 * math.sqrt(max(0, degree)), 1)


def select_subgraph(
    g: nx.Graph,
    entity_types: Optional[Sequence[str]] = None,
    min_risk: float = 0.0,
    max_nodes: int = 120,
    focus: Optional[str] = None,
    depth: int = 1,
    must_include: Optional[Iterable[str]] = None,
) -> nx.Graph:
    """Choose a readable, connected subgraph.

    * ``focus`` -> ego network around that entity (``depth`` hops).
    * otherwise -> highest-risk / highest-degree nodes, expanded by their strongest neighbours.
    ``must_include`` nodes (e.g. a campaign's entities) are always kept when they pass the type filter.
    """
    types = set(entity_types) if entity_types else None
    def ok(n: str) -> bool:
        d = g.nodes[n]
        return (types is None or d.get("type") in types) and (d.get("risk_score", 0.0) >= min_risk)

    if focus and focus in g:
        ego = nx.ego_graph(g, focus, radius=depth)
        nodes = [n for n in ego.nodes if n == focus or (types is None or g.nodes[n].get("type") in types)]
        nodes.sort(key=lambda n: (n != focus, -g.nodes[n].get("risk_score", 0.0), -g.degree(n)))
        return g.subgraph(nodes[:max_nodes]).copy()

    chosen: List[str] = []
    seen: Set[str] = set()
    for n in must_include or []:
        if n in g and (types is None or g.nodes[n].get("type") in types) and n not in seen:
            chosen.append(n)
            seen.add(n)
    ranked = sorted((n for n in g.nodes if ok(n)), key=lambda n: (-g.nodes[n].get("risk_score", 0.0), -g.degree(n)))
    for n in ranked:
        if len(chosen) >= max_nodes:
            break
        if n not in seen:
            chosen.append(n)
            seen.add(n)
    # expand with strongest neighbours so nodes are not left isolated
    if len(chosen) < max_nodes:
        frontier = []
        for n in list(seen):
            for nb in g.neighbors(n):
                if nb not in seen and (types is None or g.nodes[nb].get("type") in types):
                    frontier.append((g.edges[n, nb].get("evidence_count", 1), nb))
        frontier.sort(reverse=True)
        for _, nb in frontier:
            if len(chosen) >= max_nodes:
                break
            if nb not in seen:
                chosen.append(nb)
                seen.add(nb)
    return g.subgraph(chosen).copy()


def to_cytoscape(
    sub: nx.Graph,
    campaign_membership: Optional[Dict[str, List[str]]] = None,
    alerted: Optional[Set[str]] = None,
    layout_seed: int = 42,
) -> Dict[str, Any]:
    """Serialise a subgraph to Cytoscape.js elements with deterministic positions (spring layout)."""
    campaign_membership = campaign_membership or {}
    alerted = alerted or set()
    pos = nx.spring_layout(sub, seed=layout_seed, k=1.4 / max(1.0, math.sqrt(max(1, sub.number_of_nodes())))) if sub.number_of_nodes() else {}
    nodes, edges = [], []
    for n, d in sub.nodes(data=True):
        ntype = d.get("type", "Unknown")
        risk = float(d.get("risk_score", 0.0))
        deg = sub.degree(n)
        x, y = pos.get(n, (0, 0))
        nodes.append(
            {
                "data": {
                    "id": n, "label": str(d.get("value", n))[:34], "type": ntype,
                    "risk": round(risk, 1), "degree": int(deg), "occurrences": int(d.get("occurrence_count", 1)),
                    "size": node_size(risk, deg), "color": NODE_COLORS.get(ntype, "#94a3b8"),
                    "alerted": n in alerted, "campaigns": campaign_membership.get(n, []),
                },
                "position": {"x": float(x) * 900, "y": float(y) * 900},
            }
        )
    for u, v, d in sub.edges(data=True):
        rels = d.get("relations") or [{"source": u, "target": v, "type": d.get("relationship_type", "RELATED"), "evidence_count": d.get("evidence_count", 1)}]
        explanation = " | ".join(explain_relationship(r["source"], r["target"], r["type"], r["evidence_count"]) for r in rels)
        edges.append(
            {
                "data": {
                    "id": f"{u}→{v}", "source": u, "target": v,
                    "rtype": "/".join(sorted({r["type"] for r in rels})),
                    "evidence": int(d.get("evidence_count", 1)), "explanation": explanation,
                }
            }
        )
    return {"nodes": nodes, "edges": edges}


def events_for_entity(events: pd.DataFrame, entity_id: str) -> pd.DataFrame:
    """All events that involve the given entity (``Type:value``)."""
    if events.empty or ":" not in entity_id:
        return events.iloc[0:0]
    etype, value = entity_id.split(":", 1)
    mask = pd.Series(False, index=events.index)
    for col in ENTITY_COLUMNS.get(etype, []):
        if col in events.columns:
            mask |= events[col].astype(str) == value
    return events[mask]


def entities_for_event(event: Dict[str, Any]) -> List[str]:
    """Entity ids referenced by a single event row."""
    out: List[str] = []
    for etype, cols in ENTITY_COLUMNS.items():
        for c in cols:
            v = event.get(c)
            if v is not None and not (isinstance(v, float) and math.isnan(v)) and str(v).strip() and str(v).lower() not in ("nan", "none"):
                eid = f"{etype}:{v}"
                if eid not in out:
                    out.append(eid)
    return out


def entity_detail(
    g: nx.Graph,
    entity_id: str,
    events: pd.DataFrame,
    campaigns: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Everything the side panel needs about one entity, derived from stored data."""
    if entity_id not in g:
        return {}
    d = g.nodes[entity_id]
    rel_ev = events_for_entity(events, entity_id)
    ev_ids = set(rel_ev["event_id"]) if not rel_ev.empty else set()
    camp_ids = [c["campaign_id"] for c in campaigns if ev_ids & set(c.get("event_ids", []))]
    ent_alerts = [a for a in alerts if a.get("entity_id") == entity_id or a.get("event_id") in ev_ids]
    neighbours = []
    for nb in g.neighbors(entity_id):
        ed = g.edges[entity_id, nb]
        for r in ed.get("relations", [{"source": entity_id, "target": nb, "type": ed.get("relationship_type", "RELATED"), "evidence_count": ed.get("evidence_count", 1)}]):
            neighbours.append(
                {
                    "entity": nb, "type": g.nodes[nb].get("type"), "risk": round(float(g.nodes[nb].get("risk_score", 0.0)), 1),
                    "relationship": r["type"], "evidence_count": r["evidence_count"],
                    "explanation": explain_relationship(r["source"], r["target"], r["type"], r["evidence_count"]),
                }
            )
    neighbours.sort(key=lambda x: (-x["risk"], -x["evidence_count"]))
    return {
        "entity_id": entity_id, "type": d.get("type"), "value": d.get("value"),
        "risk_score": round(float(d.get("risk_score", 0.0)), 1),
        "occurrences": int(d.get("occurrence_count", 1)), "degree": int(g.degree(entity_id)),
        "event_count": int(len(rel_ev)), "anomalous_events": int((rel_ev["is_anomaly"] == True).sum()) if not rel_ev.empty else 0,  # noqa: E712
        "campaigns": camp_ids, "alerts": ent_alerts[:25], "neighbours": neighbours,
        "first_seen": str(rel_ev["timestamp"].min()) if not rel_ev.empty else None,
        "last_seen": str(rel_ev["timestamp"].max()) if not rel_ev.empty else None,
    }


def event_nodes_for(
    events: pd.DataFrame,
    entity_ids: Iterable[str],
    existing_nodes: Set[str],
    limit: int = 25,
) -> Dict[str, Any]:
    """Real telemetry events attached as extra "Event" nodes around chosen entities (most anomalous first)."""
    if events.empty:
        return {"nodes": [], "edges": []}
    mask = pd.Series(False, index=events.index)
    for eid in entity_ids:
        mask |= events.index.isin(events_for_entity(events, eid).index)
    sub = events[mask].sort_values(["is_anomaly", "anomaly_score"], ascending=False).head(limit)
    nodes, edges = [], []
    for _, row in sub.iterrows():
        evid = f"Event:{row['event_id']}"
        nodes.append(
            {
                "data": {
                    "id": evid, "label": str(row["event_type"]), "type": "Event", "risk": round(float(row.get("anomaly_score") or 0.0), 1),
                    "degree": 0, "occurrences": 1, "size": 12 + 0.12 * float(row.get("anomaly_score") or 0.0),
                    "color": NODE_COLORS["Event"], "alerted": False, "campaigns": [], "event_id": row["event_id"],
                }
            }
        )
        for ent in entities_for_event(row.to_dict()):
            if ent in existing_nodes:
                edges.append(
                    {"data": {"id": f"{evid}→{ent}", "source": evid, "target": ent, "rtype": "INVOLVES", "evidence": 1,
                              "explanation": f"Event {row['event_id']} ({row['event_type']}) involves {ent.split(':', 1)[1]}."}}
                )
    return {"nodes": nodes, "edges": edges}
