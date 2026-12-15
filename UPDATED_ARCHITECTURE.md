# GhostTrace · updated architecture

```
app.py (router) ──> dashboard/views/*  (9 pages, each exposes render())
                         │  uses
        dashboard/data_access.py  (cache per DB version)   dashboard/nav.py (cross-page navigation)
        dashboard/components/{ui.py, graph_component.py + threat_graph_frontend/ (Cytoscape.js)}
                         │  reads
SQLite (database/models.py, repositories.py, backup.py)
                         ▲  writes (single transaction)
src/pipeline.py ──> ingestion → preprocessing → entity_extraction → graph_engine → detection_engine (rules + IsolationForest)
                    → graph_engine.community + temporal_analysis → campaign_engine.correlator → evaluation
src/evidence/explainer.py   evidence, benign checks, facts/hypotheses
src/ai_agent/investigator.py  deterministic reports/answers, optional verified LLM rewrite
src/evaluation/{model_lab.py, experiment_log.py}  six-model comparison, generalization, triage; JSONL log
src/reporting/exporter.py     safe CSV, PDF
```

**Unchanged scientific core:** generator, preprocessing, extractor, knowledge graph, rules, Isolation Forest, community, temporal, correlator, evaluator, experiments.
**Added/changed:** run history table (`pipeline_runs`), snapshots, safe upload, instrumented pipeline (same algorithm order), evidence engine, graph view-model, all dashboard code, Model Lab, tests (7 → 44).

**Technology split (GitHub linguist, vendored files excluded):** Python 96.2%, HTML 3.3% (graph component), config 0.5%.

**Security:** uploads parsed as data only (extension whitelist, 50 MB, 200k rows, UTF-8); CSV formula neutralisation; HTML escaping of event data; Cytoscape labels rendered via canvas/`textContent`; restore-snapshot path validation; status whitelist; secrets only via environment (`.env.example`); tests run on a temp DB and can never touch real data.
