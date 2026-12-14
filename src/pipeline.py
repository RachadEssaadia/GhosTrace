"""End-to-end GhostTrace intelligence pipeline."""

import uuid
from typing import Any, Dict, Optional
import pandas as pd

from config.settings import settings
from database.db import get_session, init_db
from database.repositories import (
    bulk_insert_events,
    clear_analysis_tables,
    save_alerts,
    save_campaigns,
    save_dataset_record,
    save_entities,
    save_model_run,
    save_relationships,
    sync_detection_rules,
)
from src.campaign_engine.correlator import correlate_campaigns
from src.detection_engine.anomaly import AnomalyDetector
from src.detection_engine.rules import load_rules, run_rule_detection
from src.entity_extraction.extractor import extract_entities_and_relationships
from src.evaluation.evaluator import evaluate_detection_approaches
from src.graph_engine.community import detect_communities
from src.graph_engine.knowledge_graph import CyberKnowledgeGraph
from src.preprocessing.preprocessor import PreprocessingReport, preprocess_events
from src.temporal_analysis.temporal import analyze_temporal_patterns
from src.utils.logger import get_logger

logger = get_logger(__name__)


def run_full_pipeline(
    raw_df: pd.DataFrame,
    dataset_name: str = "ghosttrace_demo",
    source_type: str = "generated",
    contamination: float = settings.isolation_forest_contamination,
    window_minutes: int = settings.temporal_window_minutes,
    weight_graph: float = settings.weight_graph,
    weight_anomaly: float = settings.weight_anomaly,
    weight_temporal: float = settings.weight_temporal,
) -> Dict[str, Any]:
    """
    Execute the complete GhostTrace pipeline:
    1. Preprocess & validate events
    2. Build Knowledge Graph & extract entities/relationships
    3. Run Rule-Based Detection & Isolation Forest Anomaly Detection
    4. Update node risk scores & detect communities
    5. Run Temporal Analysis & Campaign Correlation
    6. Persist everything to SQLite & evaluate against ground truth (if present)
    """
    init_db()
    valid_df, invalid_df, prep_report = preprocess_events(raw_df)

    # Build Knowledge Graph
    kg = CyberKnowledgeGraph()
    kg.build_from_events(valid_df)
    entities, relationships = extract_entities_and_relationships(valid_df)

    # Rule-based detection
    rules = load_rules()
    alerts = run_rule_detection(valid_df, rules)

    # ML Anomaly Detection (unsupervised)
    detector = AnomalyDetector(contamination=contamination)
    scored_df, model_info = detector.fit_predict(valid_df, kg.graph)

    # Propagate risk scores to graph nodes
    for a in alerts:
        if a.get("entity_id"):
            sev_score = {"critical": 90.0, "high": 75.0, "medium": 50.0, "low": 25.0}.get(
                a["severity"].lower(), 40.0
            )
            kg.update_node_risk(a["entity_id"], sev_score)

    anom_events = scored_df[scored_df["is_anomaly"] == True]
    for _, row in anom_events.iterrows():
        for col, etype in [
            ("user_id", "User"),
            ("domain", "Domain"),
            ("destination_ip", "IP"),
            ("source_ip", "IP"),
        ]:
            val = row.get(col)
            if pd.notna(val) and str(val).strip():
                kg.update_node_risk(f"{etype}:{val}", float(row["anomaly_score"]))

    # Sync updated node risk scores back to entities list
    for ent in entities:
        eid = ent["entity_id"]
        if eid in kg.graph:
            ent["risk_score"] = kg.graph.nodes[eid].get("risk_score", 0.0)

    # Community detection & temporal correlation
    communities = detect_communities(kg.graph)
    temporal_info = analyze_temporal_patterns(scored_df, window_minutes=window_minutes)

    # Campaign correlation
    campaigns = correlate_campaigns(
        scored_df,
        kg.graph,
        communities,
        alerts,
        temporal_info,
        weight_graph=weight_graph,
        weight_anomaly=weight_anomaly,
        weight_temporal=weight_temporal,
    )

    # Evaluation (only uses ground_truth_label if present)
    eval_results = evaluate_detection_approaches(scored_df, campaigns)

    # Persist to SQLite
    with get_session() as session:
        clear_analysis_tables(session)
        sync_detection_rules(session, rules)
        ds = save_dataset_record(
            session,
            {
                "name": dataset_name,
                "source_type": source_type,
                "total_records": prep_report.total_records,
                "valid_records": prep_report.valid_records,
                "invalid_records": prep_report.invalid_records,
                "duplicate_records": prep_report.duplicate_records,
            },
        )
        bulk_insert_events(session, scored_df, dataset_id=ds.id)
        save_entities(session, entities)
        save_relationships(session, relationships)
        save_alerts(session, alerts)
        # Keep a copy of event_ids for return before save_campaigns pops it
        campaigns_copy = [dict(c) for c in campaigns]
        save_campaigns(session, campaigns_copy)

        metrics_a = eval_results.get("approach_a_isolated", {}) if eval_results.get("evaluated") else {}
        save_model_run(
            session,
            {
                "run_id": f"RUN-{uuid.uuid4().hex[:8].upper()}",
                "model_name": "IsolationForest",
                "contamination": contamination,
                "total_events": model_info["total_events"],
                "anomalies_detected": model_info["anomalies_detected"],
                "precision": metrics_a.get("precision"),
                "recall": metrics_a.get("recall"),
                "f1_score": metrics_a.get("f1_score"),
                "model_path": model_info["model_path"],
            },
        )

    return {
        "events_df": scored_df,
        "invalid_df": invalid_df,
        "preprocessing_report": prep_report,
        "knowledge_graph": kg,
        "entities": entities,
        "relationships": relationships,
        "alerts": alerts,
        "communities": communities,
        "temporal_info": temporal_info,
        "campaigns": campaigns,
        "model_info": model_info,
        "evaluation": eval_results,
    }
