# GhostTrace — Entity & Relationship Intelligence Report

## 1. Entity Intelligence (`src/entity_extraction/intelligence.py`)
For every entity in the Knowledge Graph, `compute_entity_intelligence()` calculates:
- **Frequency & Rarity:** `rarity = 1 / (1 + log1p(frequency))`
- **Associated Events, Distinct Users, Distinct Event Types**
- **Temporal Activity Span (hours)**
- **Suspicious Association Count** (anomalous events + rule alerts)
- **Graph Centrality** (NetworkX degree centrality)
- **Common Infrastructure Flag (`is_common_infra`):** Internal IPs (`10.x`, `192.168.x`, `127.x`) or entities appearing in `>= 1.5%` of all events.

## 2. Relationship Intelligence
`compute_weighted_relationships()` scores edges using:
- **Relationship Type Weight:** `RESOLVES_TO` (0.90), `CONNECTED_TO` (0.85), `ACCESSED` (0.75), `CONTAINS` (0.70), `AUTHENTICATED_FROM` (0.60), `ASSOCIATED_WITH` (0.50).
- **Entity Rarity Factor:** Average rarity of source and target nodes.
- **Common Infrastructure Penalty:** `0.35x` multiplier when either endpoint is common infrastructure.
- **Evidence Frequency Factor:** `min(1.5, 1.0 + 0.1 * log1p(evidence_count))`.
