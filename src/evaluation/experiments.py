"""Calibration Experiments: Original vs Weighted Graph vs Graph+Anomaly vs Graph+Anomaly+Temporal."""

import json
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd

from config.settings import settings
from src.campaign_engine.correlator import correlate_campaigns
from src.data_generator.generator import SyntheticDatasetGenerator
from src.detection_engine.anomaly import AnomalyDetector
from src.detection_engine.rules import load_rules, run_rule_detection
from src.evaluation.evaluator import evaluate_detection_approaches
from src.graph_engine.community import detect_communities
from src.graph_engine.knowledge_graph import CyberKnowledgeGraph
from src.preprocessing.preprocessor import preprocess_events
from src.temporal_analysis.temporal import analyze_temporal_patterns


def run_calibration_experiments(
    val_seed: int = 101,
    test_seed: int = 42,
    num_events: int = 10000,
    num_campaigns: int = 2,
) -> Dict[str, Any]:
    """
    Run 4 detection configurations on a validation set and a separate test set.
    Exports experiment_results.csv and confusion_matrices.json.
    """
    settings.ensure_directories()
    all_rows: List[Dict[str, Any]] = []
    cms: Dict[str, Any] = {}

    for split_name, seed in [("validation", val_seed), ("test", test_seed)]:
        gen = SyntheticDatasetGenerator(seed=seed)
        raw_df = gen.generate(num_events=num_events, num_campaigns=num_campaigns)
        valid_df, _, _ = preprocess_events(raw_df)

        kg = CyberKnowledgeGraph()
        kg.build_from_events(valid_df)
        alerts = run_rule_detection(valid_df, load_rules())
        detector = AnomalyDetector(contamination=0.05)
        scored_df, _ = detector.fit_predict(valid_df, kg.graph)

        for a in alerts:
            if a.get("entity_id"):
                sev_score = {"critical": 90.0, "high": 75.0, "medium": 50.0, "low": 25.0}.get(
                    a["severity"].lower(), 40.0
                )
                kg.update_node_risk(a["entity_id"], sev_score)

        for _, row in scored_df[scored_df["is_anomaly"] == True].iterrows():
            for col, etype in [("user_id", "User"), ("domain", "Domain"), ("destination_ip", "IP"), ("source_ip", "IP")]:
                val = row.get(col)
                if pd.notna(val) and str(val).strip():
                    kg.update_node_risk(f"{etype}:{val}", float(row["anomaly_score"]))

        communities = detect_communities(kg.graph)
        temporal_info = analyze_temporal_patterns(scored_df, window_minutes=60)

        configs = [
            ("1_Original_Graph", {"mode": "original", "weight_graph": 0.4, "weight_anomaly": 0.35, "weight_temporal": 0.25}),
            ("2_Weighted_Graph", {"mode": "improved", "weight_graph": 1.0, "weight_anomaly": 0.0, "weight_temporal": 0.0}),
            ("3_Graph_Plus_Anomaly", {"mode": "improved", "weight_graph": 0.55, "weight_anomaly": 0.45, "weight_temporal": 0.0, "min_campaign_risk": 35.0}),
            ("4_Graph_Anomaly_Temporal", {"mode": "improved", "weight_graph": 0.40, "weight_anomaly": 0.35, "weight_temporal": 0.25, "min_campaign_risk": 45.0}),
        ]

        for exp_name, kwargs in configs:
            camps = correlate_campaigns(scored_df, kg.graph, communities, alerts, temporal_info, **kwargs)
            ev = evaluate_detection_approaches(scored_df, camps)
            b = ev["approach_b_graph_correlation"]
            cm = b["confusion_matrix"]
            tn, fp, fn, tp = cm[0][0], cm[0][1], cm[1][0], cm[1][1]
            fpr = round(fp / max(1, fp + tn), 4)
            tpr = round(tp / max(1, tp + fn), 4)

            all_rows.append(
                {
                    "split": split_name,
                    "experiment": exp_name,
                    "campaigns_detected": len(camps),
                    "precision": b["precision"],
                    "recall": b["recall"],
                    "f1_score": b["f1_score"],
                    "fpr": fpr,
                    "tpr": tpr,
                    "true_positives": tp,
                    "false_positives": fp,
                }
            )
            cms[f"{split_name}_{exp_name}"] = cm

    res_df = pd.DataFrame(all_rows)
    csv_path = settings.exports_dir / "experiment_results.csv"
    cm_path = settings.exports_dir / "confusion_matrices.json"
    res_df.to_csv(csv_path, index=False)
    with open(cm_path, "w", encoding="utf-8") as f:
        json.dump(cms, f, indent=2)

    return {"results_df": res_df, "confusion_matrices": cms, "csv_path": str(csv_path), "cm_path": str(cm_path)}
