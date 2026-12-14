"""Entity and Relationship Intelligence Layer for GhostTrace."""

import math
from typing import Any, Dict, List
import networkx as nx
import pandas as pd

from src.utils.logger import get_logger

logger = get_logger(__name__)

RELATIONSHIP_TYPE_WEIGHTS = {
    "RESOLVES_TO": 0.90,
    "CONNECTED_TO": 0.85,
    "ACCESSED": 0.75,
    "CONTAINS": 0.70,
    "AUTHENTICATED_FROM": 0.60,
    "ASSOCIATED_WITH": 0.50,
}


def compute_entity_intelligence(
    df: pd.DataFrame,
    graph: nx.Graph,
    alerts: List[Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """
    Compute rich intelligence metrics for every entity in the graph:
    frequency, rarity, associated_events, distinct_users, distinct_event_types,
    temporal_span_hours, suspicious_association_count, graph_centrality, is_common_infra.
    """
    if df.empty or graph.number_of_nodes() == 0:
        return {}

    total_events = max(1, len(df))
    centrality = nx.degree_centrality(graph)
    alert_entities = {a["entity_id"] for a in alerts if a.get("entity_id")}

    # Precompute column value -> event subsets
    col_map = {
        "User": "user_id",
        "Email": "email",
        "IP": "destination_ip",
        "Domain": "domain",
        "Hostname": "hostname",
    }

    intel: Dict[str, Dict[str, Any]] = {}
    for node_id, data in graph.nodes(data=True):
        ntype = data.get("type", "Unknown")
        val = data.get("value", node_id)
        freq = int(data.get("occurrence_count", 1))
        rarity = round(1.0 / (1.0 + math.log1p(freq)), 4)

        col = col_map.get(ntype)
        if col and col in df.columns:
            sub = df[df[col] == val]
            distinct_users = int(sub["user_id"].dropna().nunique())
            distinct_types = int(sub["event_type"].dropna().nunique())
            susp_assoc = int((sub["is_anomaly"] == True).sum()) if "is_anomaly" in sub.columns else 0
            if not sub.empty:
                ts = pd.to_datetime(sub["timestamp"])
                span_hours = round((ts.max() - ts.min()).total_seconds() / 3600.0, 2)
            else:
                span_hours = 0.0
        else:
            distinct_users = 0
            distinct_types = 0
            susp_assoc = 0
            span_hours = 0.0

        is_internal_ip = ntype == "IP" and str(val).startswith(("10.", "192.168.", "127."))
        is_common_infra = is_internal_ip or ((freq / total_events) >= 0.015)

        intel[node_id] = {
            "entity_id": node_id,
            "entity_type": ntype,
            "value": val,
            "frequency": freq,
            "rarity": rarity,
            "associated_events": freq,
            "distinct_users": distinct_users,
            "distinct_event_types": distinct_types,
            "temporal_span_hours": span_hours,
            "suspicious_association_count": susp_assoc + (1 if node_id in alert_entities else 0),
            "graph_centrality": round(float(centrality.get(node_id, 0.0)), 4),
            "is_common_infra": is_common_infra,
        }

    logger.info("Computed entity intelligence for %d entities", len(intel))
    return intel


def compute_weighted_relationships(
    graph: nx.Graph,
    entity_intel: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Score each graph edge by relationship type, entity rarity, and evidence count,
    down-weighting generic/common infrastructure edges.
    """
    weighted: List[Dict[str, Any]] = []
    for u, v, d in graph.edges(data=True):
        rtype = d.get("relationship_type", "ASSOCIATED_WITH")
        base_w = RELATIONSHIP_TYPE_WEIGHTS.get(rtype, 0.5)
        u_intel = entity_intel.get(u, {})
        v_intel = entity_intel.get(v, {})

        rarity_factor = 0.5 * (u_intel.get("rarity", 0.5) + v_intel.get("rarity", 0.5))
        common_penalty = 0.35 if (u_intel.get("is_common_infra") or v_intel.get("is_common_infra")) else 1.0
        ev_count = int(d.get("evidence_count", 1))
        ev_factor = min(1.5, 1.0 + 0.1 * math.log1p(ev_count))

        weight = round(base_w * rarity_factor * common_penalty * ev_factor, 4)
        weighted.append(
            {
                "source": u,
                "target": v,
                "relationship_type": rtype,
                "evidence_count": ev_count,
                "weight": weight,
            }
        )

    weighted.sort(key=lambda x: x["weight"], reverse=True)
    return weighted
