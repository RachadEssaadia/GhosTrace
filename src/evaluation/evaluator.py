"""Scientific Evaluation Module: Isolated Event Detection vs Graph-Based Correlation."""

from typing import Any, Dict, List
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from src.utils.logger import get_logger

logger = get_logger(__name__)


def evaluate_detection_approaches(
    df: pd.DataFrame,
    campaigns: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Compare Approach A (Isolated Event Detection via Isolation Forest alone)
    against Approach B (Graph-Based Campaign Correlation).

    Uses `ground_truth_label` ONLY for evaluation.
    """
    if df.empty or "ground_truth_label" not in df.columns or df["ground_truth_label"].isna().all():
        return {"evaluated": False, "reason": "No ground_truth_label available in dataset."}

    labeled = df[df["ground_truth_label"].notna()].copy()
    if labeled.empty:
        return {"evaluated": False, "reason": "No ground_truth_label available in dataset."}

    # Ground truth: 1 if coordinated_campaign or isolated_anomaly, 0 if normal
    y_true_all = (labeled["ground_truth_label"] != "normal").astype(int).values
    if int(y_true_all.sum()) == 0:
        return {
            "evaluated": False,
            "reason": "Labeled rows contain only 'normal' provenance labels; no positive ground truth is available.",
        }
    y_true_camp = (labeled["ground_truth_label"] == "coordinated_campaign").astype(int).values

    # Approach A: Isolated ML anomaly detection
    y_pred_a = labeled["is_anomaly"].astype(int).values
    metrics_a = _compute_metrics(y_true_all, y_pred_a)

    # Approach B: Graph-based campaign correlation (events belonging to detected campaigns)
    camp_event_ids = set()
    for c in campaigns:
        camp_event_ids.update(c.get("event_ids", []))
    y_pred_b = labeled["event_id"].isin(camp_event_ids).astype(int).values
    metrics_b = _compute_metrics(y_true_camp, y_pred_b)

    return {
        "evaluated": True,
        "approach_a_isolated": metrics_a,
        "approach_b_graph_correlation": metrics_b,
        "campaign_level": evaluate_campaign_level(labeled, campaigns),
        "note": "Evaluated on synthetic ground-truth labels; real-world performance requires operational validation.",
    }


def evaluate_campaign_level(
    df: pd.DataFrame,
    campaigns: List[Dict[str, Any]],
    overlap_threshold: float = 0.30,
) -> Dict[str, Any]:
    """
    Evaluate detected campaigns against ground_truth_campaign using event overlap.
    """
    if "ground_truth_campaign" not in df.columns:
        return {"evaluated": False}
    gt_camps = df.dropna(subset=["ground_truth_campaign"]).groupby("ground_truth_campaign")["event_id"].apply(set).to_dict()
    if not gt_camps:
        return {"evaluated": False}

    matched_gt = set()
    matched_pred = 0
    for c in campaigns:
        c_evs = set(c.get("event_ids", []))
        if not c_evs:
            continue
        best_gt = None
        best_overlap = 0.0
        for gt_name, gt_evs in gt_camps.items():
            overlap = len(c_evs & gt_evs) / max(1, len(gt_evs))
            if overlap > best_overlap:
                best_overlap = overlap
                best_gt = gt_name
        if best_overlap >= overlap_threshold and best_gt is not None:
            matched_pred += 1
            matched_gt.add(best_gt)

    prec = round(matched_pred / max(1, len(campaigns)), 4)
    rec = round(len(matched_gt) / max(1, len(gt_camps)), 4)
    f1 = round(2 * prec * rec / max(1e-6, prec + rec), 4) if (prec + rec) > 0 else 0.0
    return {
        "evaluated": True,
        "gt_campaigns": len(gt_camps),
        "pred_campaigns": len(campaigns),
        "matched_gt_campaigns": len(matched_gt),
        "campaign_precision": prec,
        "campaign_recall": rec,
        "campaign_f1": f1,
    }


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": cm.tolist(),
        "false_positives": int(cm[0][1]),
        "true_positives": int(cm[1][1]),
    }
