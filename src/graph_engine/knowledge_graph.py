"""NetworkX-based heterogeneous Cybersecurity Knowledge Graph Engine."""

from typing import Any, Dict, List, Optional, Tuple
import networkx as nx
import pandas as pd

from src.entity_extraction.extractor import extract_entities_and_relationships
from src.utils.logger import get_logger

logger = get_logger(__name__)


class CyberKnowledgeGraph:
    """Heterogeneous cybersecurity knowledge graph built with NetworkX."""

    def __init__(self) -> None:
        self.graph: nx.Graph = nx.Graph()

    def build_from_events(self, df: pd.DataFrame) -> None:
        """Construct the knowledge graph from processed events."""
        self.graph.clear()
        if df.empty:
            return

        entities, relationships = extract_entities_and_relationships(df)

        for ent in entities:
            self.graph.add_node(
                ent["entity_id"],
                type=ent["entity_type"],
                value=ent["value"],
                first_seen=ent["first_seen"],
                last_seen=ent["last_seen"],
                occurrence_count=ent["occurrence_count"],
                risk_score=ent["risk_score"],
            )

        for rel in relationships:
            self.graph.add_edge(
                rel["source_entity"],
                rel["target_entity"],
                relationship_type=rel["relationship_type"],
                timestamp=rel["timestamp"],
                confidence=rel["confidence"],
                evidence_count=rel["evidence_count"],
            )

        logger.info(
            "Knowledge graph built: %d nodes, %d edges",
            self.graph.number_of_nodes(),
            self.graph.number_of_edges(),
        )

    def update_node_risk(self, entity_id: str, risk_score: float) -> None:
        """Update the risk score of an entity node."""
        if entity_id in self.graph:
            self.graph.nodes[entity_id]["risk_score"] = max(
                self.graph.nodes[entity_id].get("risk_score", 0.0),
                min(100.0, float(risk_score)),
            )

    def get_neighbors(self, entity_id: str, depth: int = 1) -> nx.Graph:
        """Return ego subgraph around an entity up to `depth` hops."""
        if entity_id not in self.graph:
            return nx.Graph()
        return nx.ego_graph(self.graph, entity_id, radius=depth)

    def shortest_path(self, source_id: str, target_id: str) -> Optional[List[str]]:
        """Find shortest path between two entities if one exists."""
        if source_id not in self.graph or target_id not in self.graph:
            return None
        try:
            return nx.shortest_path(self.graph, source=source_id, target=target_id)
        except nx.NetworkXNoPath:
            return None

    def get_connected_components(self) -> List[set]:
        """Return connected components sorted by size descending."""
        return sorted(nx.connected_components(self.graph), key=len, reverse=True)

    def compute_centrality(self) -> Dict[str, float]:
        """Compute degree centrality for all nodes."""
        if self.graph.number_of_nodes() == 0:
            return {}
        return nx.degree_centrality(self.graph)

    def extract_suspicious_subgraph(self, min_risk: float = 40.0) -> nx.Graph:
        """Extract subgraph containing high-risk nodes and their immediate neighbors."""
        suspicious_nodes = {
            n for n, d in self.graph.nodes(data=True) if d.get("risk_score", 0.0) >= min_risk
        }
        expanded = set(suspicious_nodes)
        for n in suspicious_nodes:
            expanded.update(self.graph.neighbors(n))
        return self.graph.subgraph(expanded).copy()

    def filter_graph(
        self,
        entity_types: Optional[List[str]] = None,
        min_risk: float = 0.0,
    ) -> nx.Graph:
        """Filter graph by entity type and minimum risk score."""
        nodes = []
        for n, d in self.graph.nodes(data=True):
            if entity_types and d.get("type") not in entity_types:
                continue
            if d.get("risk_score", 0.0) < min_risk:
                continue
            nodes.append(n)
        return self.graph.subgraph(nodes).copy()

    def get_statistics(self) -> Dict[str, Any]:
        """Return summary statistics of the knowledge graph."""
        n_nodes = self.graph.number_of_nodes()
        n_edges = self.graph.number_of_edges()
        type_counts: Dict[str, int] = {}
        for _, d in self.graph.nodes(data=True):
            t = d.get("type", "Unknown")
            type_counts[t] = type_counts.get(t, 0) + 1

        return {
            "nodes": n_nodes,
            "edges": n_edges,
            "components": nx.number_connected_components(self.graph) if n_nodes > 0 else 0,
            "density": round(nx.density(self.graph), 5) if n_nodes > 1 else 0.0,
            "type_counts": type_counts,
        }
