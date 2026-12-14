"""Phase 3 Ablation and 10-Seed Robustness Experiments."""

from typing import Any, Dict, List
import pandas as pd

from config.settings import settings
from src.campaign_engine.correlator import correlate_campaigns
from src.data_generator.generator import SyntheticDatasetGenerator
from src.detection_engine.anomaly import AnomalyDetector
from src.detection_engine.rules import load_rules, run_rule_detection
from src.entity_extraction.intelligence import (
    compute_entity_intelligence,
    compute_weighted_relationships,
)
from src.evaluation.evaluator import evaluate_detection_approaches
from src.graph_engine.community import detect_communities
from src.graph_engine.knowledge_graph import CyberKnowledgeGraph
from src.preprocessing.preprocessor import preprocess_events
from src.temporal_analysis.temporal import analyze_temporal_patterns


def _run_single_seed(seed: int) -> Dict[str, Any]:
    df, _, _ = preprocess_events(SyntheticDatasetGenerator(seed=seed).generate(10000, 2))
    kg = CyberKnowledgeGraph()
    kg.build_from_events(df)
    alerts = run_rule_detection(df, load_rules())
    scored, _ = AnomalyDetector(0.05).fit_predict(df, kg.graph)

    for a in alerts:
        if a.get("entity_id"):
            kg.update_node_risk(a["entity_id"], 75.0)
    for _, r in scored[scored["is_anomaly"] == True].iterrows():
        for col, et in [("user_id", "User"), ("domain", "Domain"), ("destination_ip", "IP")]:
            if pd.notna(r.get(col)):
                kg.update_node_risk(f"{et}:{r[col]}", float(r["anomaly_score"]))

    intel = compute_entity_intelligence(scored, kg.graph, alerts)
    weighted_rels = compute_weighted_relationships(kg.graph, intel)
    comms = detect_communities(kg.graph)
    temp = analyze_temporal_patterns(scored, 60)
    return {
        "df": scored,
        "kg": kg,
        "alerts": alerts,
        "intel": intel,
        "weighted_rels": weighted_rels,
        "comms": comms,
        "temp": temp,
    }


def run_phase3_experiments() -> Dict[str, Any]:
    """Run ablation study (seed=42) and 10-seed robustness study."""
    settings.ensure_directories()

    # 1. Ablation on seed=42
    base = _run_single_seed(42)
    ablation_configs = [
        ("Graph_Only", {"mode": "improved", "weight_graph": 1.0, "weight_anomaly": 0.0, "weight_temporal": 0.0, "min_campaign_risk": 35.0}),
        ("Graph_Plus_Anomaly", {"mode": "improved", "weight_graph": 0.55, "weight_anomaly": 0.45, "weight_temporal": 0.0, "min_campaign_risk": 35.0}),
        ("Graph_Plus_Temporal", {"mode": "improved", "weight_graph": 0.60, "weight_anomaly": 0.0, "weight_temporal": 0.40, "min_campaign_risk": 35.0}),
        ("Graph_Plus_Entity_Intel", {"mode": "improved", "weight_graph": 0.70, "weight_anomaly": 0.30, "weight_temporal": 0.0, "min_campaign_risk": 35.0}),
        ("Full_Combined_Model", {"mode": "improved", "weight_graph": 0.40, "weight_anomaly": 0.35, "weight_temporal": 0.25, "min_campaign_risk": 35.0}),
    ]

    ablation_rows: List[Dict[str, Any]] = []
    for name, kwargs in ablation_configs:
        camps = correlate_campaigns(
            base["df"], base["kg"].graph, base["comms"], base["alerts"], base["temp"], **kwargs
        )
        ev = evaluate_detection_approaches(base["df"], camps)
        b = ev["approach_b_graph_correlation"]
        cl = ev["campaign_level"]
        ablation_rows.append(
            {
                "ablation": name,
                "campaigns_detected": len(camps),
                "event_precision": b["precision"],
                "event_recall": b["recall"],
                "event_f1": b["f1_score"],
                "false_positives": b["false_positives"],
                "campaign_precision": cl["campaign_precision"],
                "campaign_recall": cl["campaign_recall"],
                "campaign_f1": cl["campaign_f1"],
            }
        )
    ablation_df = pd.DataFrame(ablation_rows)
    ablation_df.to_csv(settings.exports_dir / "ABLATION_RESULTS.csv", index=False)

    # 2. 10-Seed Robustness
    seeds = [42, 7, 21, 99, 101, 123, 256, 512, 777, 999]
    rob_rows: List[Dict[str, Any]] = []
    for s in seeds:
        st = _run_single_seed(s)
        camps = correlate_campaigns(
            st["df"], st["kg"].graph, st["comms"], st["alerts"], st["temp"],
            mode="improved", weight_graph=0.40, weight_anomaly=0.35, weight_temporal=0.25, min_campaign_risk=35.0,
        )
        ev = evaluate_detection_approaches(st["df"], camps)
        b = ev["approach_b_graph_correlation"]
        cl = ev["campaign_level"]
        cm = b["confusion_matrix"]
        fpr = round(cm[0][1] / max(1, cm[0][1] + cm[0][0]), 4)
        rob_rows.append(
            {
                "seed": s,
                "campaigns_detected": len(camps),
                "event_precision": b["precision"],
                "event_recall": b["recall"],
                "event_f1": b["f1_score"],
                "fpr": fpr,
                "campaign_precision": cl["campaign_precision"],
                "campaign_recall": cl["campaign_recall"],
                "campaign_f1": cl["campaign_f1"],
            }
        )
    rob_df = pd.DataFrame(rob_rows)
    rob_df.to_csv(settings.exports_dir / "ROBUSTNESS_RESULTS.csv", index=False)

    return {"ablation_df": ablation_df, "robustness_df": rob_df}
