"""Unsupervised Machine Learning Anomaly Detection using Isolation Forest."""

from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import networkx as nx
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from config.settings import settings
from src.utils.logger import get_logger

logger = get_logger(__name__)

FEATURE_COLUMNS = [
    "auth_fail_count_user",
    "unique_dst_per_user",
    "user_event_freq",
    "domain_rarity",
    "dst_ip_rarity",
    "hour_of_day",
    "is_off_hours",
    "graph_degree_user",
    "is_failed_status",
]


def engineer_features(df: pd.DataFrame, graph: nx.Graph | None = None) -> pd.DataFrame:
    """
    Create numerical features for unsupervised anomaly detection.
    Never uses ground_truth_label or ground_truth_campaign.
    """
    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"])

    # User-level aggregations
    failed_auth = work[
        (work["event_type"] == "authentication")
        & (work["status"].astype(str).str.lower() == "failed")
    ]
    user_fail_counts = failed_auth.groupby("user_id").size().to_dict()
    user_total_counts = work.groupby("user_id").size().to_dict()
    user_unique_dst = work.groupby("user_id")["destination_ip"].nunique().to_dict()

    # Rarity (inverse frequency)
    total_events = max(1, len(work))
    dom_counts = work["domain"].value_counts().to_dict()
    ip_counts = work["destination_ip"].value_counts().to_dict()

    features = pd.DataFrame(index=work.index)
    features["auth_fail_count_user"] = work["user_id"].map(user_fail_counts).fillna(0.0)
    features["unique_dst_per_user"] = work["user_id"].map(user_unique_dst).fillna(0.0)
    features["user_event_freq"] = work["user_id"].map(user_total_counts).fillna(0.0)
    features["domain_rarity"] = work["domain"].map(
        lambda d: 1.0 / max(1, dom_counts.get(d, total_events)) if pd.notna(d) else 0.0
    )
    features["dst_ip_rarity"] = work["destination_ip"].map(
        lambda ip: 1.0 / max(1, ip_counts.get(ip, total_events)) if pd.notna(ip) else 0.0
    )
    features["hour_of_day"] = work["timestamp"].dt.hour.astype(float)
    features["is_off_hours"] = features["hour_of_day"].isin([22, 23, 0, 1, 2, 3, 4, 5]).astype(float)

    if graph is not None:
        features["graph_degree_user"] = work["user_id"].map(
            lambda u: float(graph.degree(f"User:{u}")) if pd.notna(u) and f"User:{u}" in graph else 0.0
        )
    else:
        features["graph_degree_user"] = 0.0

    features["is_failed_status"] = (
        work["status"].astype(str).str.lower().isin(["failed", "flagged"])
    ).astype(float)

    return features[FEATURE_COLUMNS].fillna(0.0)


class AnomalyDetector:
    """Isolation Forest anomaly detector with Joblib persistence."""

    def __init__(self, contamination: float = 0.05, random_state: int = 42):
        self.contamination = contamination
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=random_state,
            n_jobs=-1,
        )
        self.feature_means_: np.ndarray | None = None
        self.feature_stds_: np.ndarray | None = None

    def fit_predict(
        self, df: pd.DataFrame, graph: nx.Graph | None = None
    ) -> Tuple[pd.DataFrame, Dict[str, Any]]:
        """Train Isolation Forest on engineered features and score all events."""
        X = engineer_features(df, graph)
        X_scaled = self.scaler.fit_transform(X)
        self.feature_means_ = X.mean().values
        self.feature_stds_ = X.std().replace(0, 1).values

        preds = self.model.fit_predict(X_scaled)
        # decision_function: higher = more normal; invert and normalize to 0-100
        raw_scores = -self.model.decision_function(X_scaled)
        min_s, max_s = raw_scores.min(), raw_scores.max()
        if max_s > min_s:
            norm_scores = ((raw_scores - min_s) / (max_s - min_s)) * 100.0
        else:
            norm_scores = np.zeros_like(raw_scores)

        out = df.copy()
        out["anomaly_score"] = np.round(norm_scores, 2)
        out["is_anomaly"] = preds == -1

        model_path = self.save()
        info = {
            "total_events": len(out),
            "anomalies_detected": int(out["is_anomaly"].sum()),
            "contamination": self.contamination,
            "model_path": str(model_path),
            "feature_columns": FEATURE_COLUMNS,
        }
        logger.info(
            "Isolation Forest detected %d/%d anomalies",
            info["anomalies_detected"],
            info["total_events"],
        )
        return out, info

    def save(self, path: Path | None = None) -> Path:
        """Persist trained model and scaler using Joblib."""
        target = path or (settings.models_dir / "isolation_forest.joblib")
        target.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "model": self.model,
                "scaler": self.scaler,
                "contamination": self.contamination,
                "feature_means": self.feature_means_,
                "feature_stds": self.feature_stds_,
            },
            target,
        )
        return target
