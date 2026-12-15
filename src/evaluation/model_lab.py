"""Model Laboratory experiments: six-way model comparison, generalization, evidence-triage evaluation.

All numbers are computed by running the real GhostTrace algorithms on reproducible
synthetic datasets. Ground-truth labels are used ONLY to score predictions.
Results are written to ``data/results`` so the dashboard can display them and
analysts can audit them. Nothing here is hard-coded.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from config.settings import settings
from src.campaign_engine.correlator import correlate_campaigns
from src.data_generator.generator import SyntheticDatasetGenerator
from src.detection_engine.anomaly import AnomalyDetector
from src.detection_engine.rules import load_rules, run_rule_detection
from src.entity_extraction.intelligence import compute_entity_intelligence
from src.evaluation.evaluator import _compute_metrics, evaluate_campaign_level
from src.evaluation.experiment_log import log_experiment
from src.evaluation.phase3_experiments import _run_single_seed
from src.evidence.explainer import build_campaign_evidence
from src.graph_engine.community import detect_communities
from src.graph_engine.knowledge_graph import CyberKnowledgeGraph
from src.preprocessing.preprocessor import preprocess_events
from src.temporal_analysis.temporal import analyze_temporal_patterns
from src.utils.logger import get_logger

logger = get_logger(__name__)

MODEL_ORDER = [
    "Rule-Based Detection",
    "Isolation Forest",
    "Original Graph Correlation",
    "Improved Graph Correlation",
    "Graph + Anomaly",
    "Graph + Anomaly + Temporal",
]

# Graph configurations are IDENTICAL to src/evaluation/experiments.py (configs 1-4)
GRAPH_CONFIGS: List[Tuple[str, Dict[str, Any]]] = [
    ("Original Graph Correlation", {"mode": "original", "weight_graph": 0.4, "weight_anomaly": 0.35, "weight_temporal": 0.25}),
    ("Improved Graph Correlation", {"mode": "improved", "weight_graph": 1.0, "weight_anomaly": 0.0, "weight_temporal": 0.0}),
    ("Graph + Anomaly", {"mode": "improved", "weight_graph": 0.55, "weight_anomaly": 0.45, "weight_temporal": 0.0, "min_campaign_risk": 35.0}),
    ("Graph + Anomaly + Temporal", {"mode": "improved", "weight_graph": 0.40, "weight_anomaly": 0.35, "weight_temporal": 0.25, "min_campaign_risk": 45.0}),
]

SPLITS = {"validation": 101, "test": 42}  # same seeds as experiments.py

GENERALIZATION_SCENARIOS = [
    # name, events, campaigns, campaign_ratio, isolated_ratio
    ("Small_1Camp_HighNoise", 5000, 1, 0.05, 0.08),
    ("Multi_4Camps_10k", 10000, 4, 0.05, 0.03),
    ("Large_15k_LowSignal", 15000, 2, 0.02, 0.03),
]
GENERALIZATION_SEED = 2026


def _run_calibration_seed(seed: int, num_events: int = 10000, num_campaigns: int = 2) -> Dict[str, Any]:
    """Setup identical to ``experiments.run_calibration_experiments`` (severity-weighted alert risk, src+dst IP propagation).

    The repository contains two harnesses that differ slightly in how risk is propagated to graph nodes:
    ``experiments.py`` (calibration table) and ``phase3_experiments.py`` (ablation / robustness). The model
    comparison uses the calibration harness so it reproduces ``experiment_results.csv`` exactly.
    """
    raw = SyntheticDatasetGenerator(seed=seed).generate(num_events=num_events, num_campaigns=num_campaigns)
    df, _, _ = preprocess_events(raw)
    kg = CyberKnowledgeGraph()
    kg.build_from_events(df)
    alerts = run_rule_detection(df, load_rules())
    scored, _ = AnomalyDetector(contamination=0.05).fit_predict(df, kg.graph)
    sev = {"critical": 90.0, "high": 75.0, "medium": 50.0, "low": 25.0}
    for a in alerts:
        if a.get("entity_id"):
            kg.update_node_risk(a["entity_id"], sev.get(a["severity"].lower(), 40.0))
    for _, row in scored[scored["is_anomaly"] == True].iterrows():  # noqa: E712
        for col, etype in [("user_id", "User"), ("domain", "Domain"), ("destination_ip", "IP"), ("source_ip", "IP")]:
            val = row.get(col)
            if pd.notna(val) and str(val).strip():
                kg.update_node_risk(f"{etype}:{val}", float(row["anomaly_score"]))
    comms = detect_communities(kg.graph)
    temp = analyze_temporal_patterns(scored, window_minutes=60)
    return {"df": scored, "kg": kg, "alerts": alerts, "comms": comms, "temp": temp}


def _fpr(cm: List[List[int]]) -> float:
    tn, fp = cm[0][0], cm[0][1]
    return round(fp / max(1, fp + tn), 4)


def _row(model: str, split: str, seed: int, target: str, y_true: np.ndarray, y_pred: np.ndarray, extra: Dict[str, Any]) -> Dict[str, Any]:
    m = _compute_metrics(y_true, y_pred)
    cm = m["confusion_matrix"]
    return {
        "split": split, "seed": seed, "model": model, "target": target,
        "precision": m["precision"], "recall": m["recall"], "f1_score": m["f1_score"],
        "false_positives": cm[0][1], "false_negatives": cm[1][0],
        "true_positives": cm[1][1], "true_negatives": cm[0][0], "fpr": _fpr(cm),
        **extra,
    }


def run_model_comparison(splits: Dict[str, int] | None = None, num_events: int = 10000) -> Dict[str, Any]:
    """Evaluate the six detection approaches on validation (seed 101) and test (seed 42) datasets."""
    t0 = time.perf_counter()
    splits = splits or SPLITS
    rows: List[Dict[str, Any]] = []
    cms: Dict[str, Any] = {}
    for split, seed in splits.items():
        st = _run_calibration_seed(seed, num_events)
        df, alerts = st["df"], st["alerts"]
        y_camp = (df["ground_truth_label"] == "coordinated_campaign").astype(int).to_numpy()
        y_any = (df["ground_truth_label"] != "normal").astype(int).to_numpy()
        n_gt = int(df["ground_truth_campaign"].dropna().nunique())

        preds: Dict[str, Tuple[np.ndarray, Dict[str, Any]]] = {}
        alerted = {a["event_id"] for a in alerts if a.get("event_id")}
        preds["Rule-Based Detection"] = (df["event_id"].isin(alerted).astype(int).to_numpy(), {"campaigns_detected": None, "campaign_precision": None, "campaign_recall": None, "campaign_f1": None})
        preds["Isolation Forest"] = (df["is_anomaly"].astype(int).to_numpy(), {"campaigns_detected": None, "campaign_precision": None, "campaign_recall": None, "campaign_f1": None})
        for name, kwargs in GRAPH_CONFIGS:
            camps = correlate_campaigns(df, st["kg"].graph, st["comms"], alerts, st["temp"], **kwargs)
            ids = {e for c in camps for e in c["event_ids"]}
            cl = evaluate_campaign_level(df, camps)
            preds[name] = (
                df["event_id"].isin(ids).astype(int).to_numpy(),
                {"campaigns_detected": len(camps), "campaign_precision": cl.get("campaign_precision"), "campaign_recall": cl.get("campaign_recall"), "campaign_f1": cl.get("campaign_f1")},
            )
        for model in MODEL_ORDER:
            y_pred, extra = preds[model]
            extra = {**extra, "gt_campaigns": n_gt, "events": len(df)}
            for target, y_true in (("coordinated_campaign", y_camp), ("any_malicious", y_any)):
                r = _row(model, split, seed, target, y_true, y_pred, extra)
                rows.append(r)
                cms[f"{split}|{model}|{target}"] = [[r["true_negatives"], r["false_positives"]], [r["false_negatives"], r["true_positives"]]]

    out = pd.DataFrame(rows)
    path = settings.results_dir / "MODEL_LAB_COMPARISON.csv"
    out.to_csv(path, index=False)
    import json
    (settings.results_dir / "MODEL_LAB_CONFUSION.json").write_text(json.dumps(cms, indent=2), encoding="utf-8")
    log_experiment("model_lab_comparison", {"splits": splits, "num_events": num_events}, [str(path)], time.perf_counter() - t0)
    return {"results_df": out, "confusion": cms}


def _run_custom(seed: int, num_events: int, num_campaigns: int = 2, campaign_ratio: float = 0.05, isolated_ratio: float = 0.03) -> Dict[str, Any]:
    raw = SyntheticDatasetGenerator(seed=seed).generate(num_events, num_campaigns, campaign_ratio=campaign_ratio, isolated_ratio=isolated_ratio)
    df, _, _ = preprocess_events(raw)
    kg = CyberKnowledgeGraph()
    kg.build_from_events(df)
    alerts = run_rule_detection(df, load_rules())
    scored, _ = AnomalyDetector(0.05).fit_predict(df, kg.graph)
    for a in alerts:
        if a.get("entity_id"):
            kg.update_node_risk(a["entity_id"], 75.0)
    for _, r in scored[scored["is_anomaly"] == True].iterrows():  # noqa: E712
        for col, et in [("user_id", "User"), ("domain", "Domain"), ("destination_ip", "IP")]:
            if pd.notna(r.get(col)):
                kg.update_node_risk(f"{et}:{r[col]}", float(r["anomaly_score"]))
    comms = detect_communities(kg.graph)
    temp = analyze_temporal_patterns(scored, 60)
    return {"df": scored, "kg": kg, "alerts": alerts, "comms": comms, "temp": temp}


def run_generalization() -> pd.DataFrame:
    """Unseen-seed, unseen-shape synthetic scenarios (never used for tuning). Full combined model, min risk 35."""
    t0 = time.perf_counter()
    rows = []
    for name, n, k, cr, ir in GENERALIZATION_SCENARIOS:
        st = _run_custom(GENERALIZATION_SEED, n, k, cr, ir)
        df = st["df"]
        camps = correlate_campaigns(
            df, st["kg"].graph, st["comms"], st["alerts"], st["temp"],
            mode="improved", weight_graph=0.40, weight_anomaly=0.35, weight_temporal=0.25, min_campaign_risk=35.0,
        )
        ids = {e for c in camps for e in c["event_ids"]}
        y = (df["ground_truth_label"] == "coordinated_campaign").astype(int).to_numpy()
        yp = df["event_id"].isin(ids).astype(int).to_numpy()
        m = _compute_metrics(y, yp)
        cl = evaluate_campaign_level(df, camps)
        rows.append(
            {
                "scenario": name, "seed": GENERALIZATION_SEED, "events": n, "gt_campaigns": k,
                "campaign_ratio": cr, "isolated_ratio": ir, "pred_campaigns": len(camps),
                "event_precision": m["precision"], "event_recall": m["recall"], "event_f1": m["f1_score"],
                "false_positives": m["confusion_matrix"][0][1], "false_negatives": m["confusion_matrix"][1][0],
                "campaign_precision": cl.get("campaign_precision"), "campaign_recall": cl.get("campaign_recall"),
                "campaign_f1": cl.get("campaign_f1"),
            }
        )
    out = pd.DataFrame(rows)
    path = settings.results_dir / "GENERALIZATION_RESULTS.csv"
    out.to_csv(path, index=False)
    log_experiment("external_generalization", {"seed": GENERALIZATION_SEED, "scenarios": [s[0] for s in GENERALIZATION_SCENARIOS]}, [str(path)], time.perf_counter() - t0,
                   notes="Scenario parameters re-implemented from scratch; figures may differ from the table in FINAL_HACKATHON_REPORT.md, which had no reproducing script.")
    return out


CONF_RANK = {"Low": 0, "Medium": 1, "High": 2}


def run_evidence_triage(seeds: List[int] | None = None) -> Dict[str, Any]:
    """Does the label-free evidence layer rank genuine campaigns above false-positive clusters better than the risk score?

    For each seed and each candidate campaign (full combined model, min risk 35):
      * truth  = ≥50% of the cluster's events are malicious in the synthetic ground truth (evaluation only),
      * risk   = the correlator's heuristic risk score,
      * triage = hypothesis-confidence rank minus the number of benign-explanation signals (no labels used).
    AUROC is computed per metric over the pooled campaigns; seeds are reported individually too.
    """
    t0 = time.perf_counter()
    seeds = seeds or [42, 7, 21, 99, 101, 123, 256, 512, 777, 999]
    rows: List[Dict[str, Any]] = []
    for seed in seeds:
        st = _run_single_seed(seed)
        df, alerts = st["df"], st["alerts"]
        camps = correlate_campaigns(
            df, st["kg"].graph, st["comms"], alerts, st["temp"],
            mode="improved", weight_graph=0.40, weight_anomaly=0.35, weight_temporal=0.25, min_campaign_risk=35.0,
        )
        for c in camps:
            ev = build_campaign_evidence(c, df, st["kg"].graph, alerts, st["temp"])
            purity = ev["evaluation_only"]["label_purity_pct"] / 100.0
            benign_n = sum(1 for b in ev["benign_checks"] if b["supports_benign"])
            conf = CONF_RANK[ev["hypotheses"][0]["confidence"]]
            rows.append(
                {
                    "seed": seed, "campaign_id": c["campaign_id"], "events": len(c["event_ids"]),
                    "risk_score": c["risk_score"], "label_purity": round(purity, 4),
                    "is_true_campaign": int(purity >= 0.5), "benign_signals": benign_n,
                    "hypothesis_confidence": ev["hypotheses"][0]["confidence"],
                    "triage_score": conf * 10 - benign_n,
                }
            )
    detail = pd.DataFrame(rows)
    summary: Dict[str, Any] = {"campaigns": int(len(detail)), "true_campaigns": int(detail["is_true_campaign"].sum())}
    if detail["is_true_campaign"].nunique() == 2:
        summary["auroc_risk_score"] = round(float(roc_auc_score(detail["is_true_campaign"], detail["risk_score"])), 4)
        summary["auroc_triage_score"] = round(float(roc_auc_score(detail["is_true_campaign"], detail["triage_score"])), 4)
    summary["mean_benign_signals_true"] = round(float(detail.loc[detail.is_true_campaign == 1, "benign_signals"].mean()), 2)
    summary["mean_benign_signals_false"] = round(float(detail.loc[detail.is_true_campaign == 0, "benign_signals"].mean()), 2)
    path = settings.results_dir / "EVIDENCE_TRIAGE_RESULTS.csv"
    detail.to_csv(path, index=False)
    pd.DataFrame([summary]).to_csv(settings.results_dir / "EVIDENCE_TRIAGE_SUMMARY.csv", index=False)
    log_experiment("evidence_triage", {"seeds": seeds}, [str(path)], time.perf_counter() - t0,
                   notes="Evidence-layer signals were designed after inspecting seed 42; the other seeds are the first out-of-design check.")
    return {"detail": detail, "summary": summary}
