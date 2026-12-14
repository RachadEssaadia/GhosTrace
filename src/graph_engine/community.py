"""Community detection on the Cybersecurity Knowledge Graph."""

from typing import Any, Dict, List
import networkx as nx
import numpy as np

from src.utils.logger import get_logger

logger = get_logger(__name__)

try:
    import community as community_louvain  # python-louvain

    HAS_LOUVAIN = True
except ImportError:
    HAS_LOUVAIN = False


def detect_communities(
    graph: nx.Graph,
    min_size: int = 3,
    suspicious_risk_threshold: float = 35.0,
) -> List[Dict[str, Any]]:
    """
    Detect communities in the knowledge graph and compute structural & risk metrics.

    Does NOT automatically classify every community as malicious.
    """
    if graph.number_of_nodes() < min_size:
        return []

    if HAS_LOUVAIN:
        partition = community_louvain.best_partition(graph, random_state=42)
        groups: Dict[int, List[str]] = {}
        for node, cid in partition.items():
            groups.setdefault(cid, []).append(node)
        raw_communities = list(groups.values())
    else:
        raw_communities = [
            list(c) for c in nx.algorithms.community.greedy_modularity_communities(graph)
        ]

    results: List[Dict[str, Any]] = []
    for idx, nodes in enumerate(raw_communities):
        if len(nodes) < min_size:
            continue
        sub = graph.subgraph(nodes)
        types = {d.get("type", "Unknown") for _, d in sub.nodes(data=True)}
        risks = [float(d.get("risk_score", 0.0)) for _, d in sub.nodes(data=True)]
        suspicious_count = sum(1 for r in risks if r >= suspicious_risk_threshold)
        suspicious_ratio = suspicious_count / len(nodes) if nodes else 0.0

        # Temporal concentration: 1 / (1 + std_dev_hours)
        timestamps = []
        for _, d in sub.nodes(data=True):
            if d.get("first_seen"):
                timestamps.append(d["first_seen"].timestamp())
        if len(timestamps) > 1:
            std_hours = float(np.std(timestamps)) / 3600.0
            temporal_conc = round(1.0 / (1.0 + std_hours), 4)
        else:
            temporal_conc = 1.0

        results.append(
            {
                "community_id": f"COMM-{idx + 1:03d}",
                "nodes": nodes,
                "node_count": sub.number_of_nodes(),
                "edge_count": sub.number_of_edges(),
                "entity_diversity": len(types),
                "suspicious_entity_count": suspicious_count,
                "suspicious_entity_ratio": round(suspicious_ratio, 4),
                "avg_risk_score": round(float(np.mean(risks)) if risks else 0.0, 2),
                "max_risk_score": round(float(np.max(risks)) if risks else 0.0, 2),
                "temporal_concentration": temporal_conc,
            }
        )

    results.sort(key=lambda x: (x["suspicious_entity_ratio"], x["avg_risk_score"]), reverse=True)
    logger.info("Detected %d communities (min_size=%d)", len(results), min_size)
    return results
