"""End-to-end GhostTrace intelligence pipeline."""

import time
import uuid
from typing import Any, Callable, Dict, List, Optional
import pandas as pd

from config.settings import settings
from database.backup import snapshot_database
from database.db import get_session, init_db
from database.repositories import (
    bulk_insert_events,
    clear_analysis_tables,
    finish_pipeline_run,
    start_pipeline_run,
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
    progress_callback: Optional[Callable[[str, float], None]] = None,
    snapshot_before: bool = False,
    external_alerts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Execute the complete GhostTrace pipeline (with run tracking):
    1. Preprocess & validate events
    2. Build Knowledge Graph & extract entities/relationships
    3. Run Rule-Based Detection & Isolation Forest Anomaly Detection
    4. Update node risk scores & detect communities
    5. Run Temporal Analysis & Campaign Correlation
    6. Persist everything to SQLite & evaluate against ground truth (if present)

    Every run is recorded in the ``pipeline_runs`` table (status, parameters,
    timings, error). When ``snapshot_before`` is True the current database is
    snapshotted first so an overwrite can always be undone. ``progress_callback``
    receives ``(stage_name, fraction_complete)``.
    """
    init_db()
    run_id = f"RUN-{uuid.uuid4().hex[:10].upper()}"
    params = {
        "contamination": contamination,
        "window_minutes": window_minutes,
        "weight_graph": weight_graph,
        "weight_anomaly": weight_anomaly,
        "weight_temporal": weight_temporal,
        "raw_records": int(len(raw_df)),
    }
    if snapshot_before:
        snap = snapshot_database(label="pre-run")
        params["snapshot"] = snap.name if snap else None
    with get_session() as session:
        start_pipeline_run(session, run_id, dataset_name, source_type, params)

    t0 = time.perf_counter()

    def _progress(stage: str, frac: float) -> None:
        logger.info("[%s] %s (%.0f%%)", run_id, stage, frac * 100)
        if progress_callback:
            progress_callback(stage, frac)

    try:
        result = _run_pipeline_stages(
            raw_df, dataset_name, source_type, contamination, window_minutes,
            weight_graph, weight_anomaly, weight_temporal, _progress,
            external_alerts=external_alerts,
        )
    except Exception as exc:
        logger.exception("Pipeline run %s failed", run_id)
        with get_session() as session:
            finish_pipeline_run(session, run_id, "failed", error_message=f"{type(exc).__name__}: {exc}")
        raise

    stats = {
        "valid_events": result["preprocessing_report"].valid_records,
        "invalid_events": result["preprocessing_report"].invalid_records,
        "entities": len(result["entities"]),
        "relationships": len(result["relationships"]),
        "alerts": len(result["alerts"]),
        "anomalies": int(result["model_info"]["anomalies_detected"]),
        "campaigns": len(result["campaigns"]),
        "wall_seconds": round(time.perf_counter() - t0, 2),
    }
    with get_session() as session:
        finish_pipeline_run(session, run_id, "success", stats=stats)
    result["run_id"] = run_id
    _progress("Complete", 1.0)
    return result


def _run_pipeline_stages(
    raw_df: pd.DataFrame,
    dataset_name: str,
    source_type: str,
    contamination: float,
    window_minutes: int,
    weight_graph: float,
    weight_anomaly: float,
    weight_temporal: float,
    _progress: Callable[[str, float], None],
    external_alerts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run the analytical stages and persist results atomically (original algorithm order preserved)."""
    _progress("Preprocessing & validation", 0.05)
    valid_df, invalid_df, prep_report = preprocess_events(raw_df)

    # Build Knowledge Graph
    _progress("Building knowledge graph", 0.15)
    kg = CyberKnowledgeGraph()
    kg.build_from_events(valid_df)
    entities, relationships = extract_entities_and_relationships(valid_df)

    # Rule-based detection (+ optional normalized external alerts, e.g. from GhostTrace Live)
    _progress("Rule-based detection", 0.30)
    rules = load_rules()
    alerts = run_rule_detection(valid_df, rules)
    if external_alerts:
        valid_ids = set(valid_df["event_id"].astype(str))
        seen_alert_ids = {a.get("alert_id") for a in alerts}
        merged_count = 0
        for ext in external_alerts:
            aid = str(ext.get("alert_id") or "").strip()
            eid = ext.get("event_id")
            if not aid or aid in seen_alert_ids:
                continue
            if eid is not None and str(eid) not in valid_ids:
                continue
            alerts.append(
                {
                    "alert_id": aid,
                    "event_id": str(eid) if eid is not None else None,
                    "rule_id": str(ext.get("rule_id") or "EXTERNAL")[:64],
                    "title": str(ext.get("title") or "External alert")[:255],
                    "severity": str(ext.get("severity") or "medium").lower()[:32],
                    "description": str(ext.get("description") or "")[:4000] or None,
                    "entity_id": str(ext.get("entity_id"))[:255] if ext.get("entity_id") else None,
                }
            )
            seen_alert_ids.add(aid)
            merged_count += 1
        if merged_count:
            logger.info("Merged %d external alert(s) into pipeline alerts", merged_count)

    # ML Anomaly Detection (unsupervised)
    _progress("Isolation Forest anomaly detection", 0.42)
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
    _progress("Community detection & temporal analysis", 0.60)
    communities = detect_communities(kg.graph)
    temporal_info = analyze_temporal_patterns(scored_df, window_minutes=window_minutes)

    # Campaign correlation
    _progress("Campaign correlation", 0.75)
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

    # Persist to SQLite (single transaction: rolls back entirely on failure)
    _progress("Persisting to SQLite", 0.88)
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
