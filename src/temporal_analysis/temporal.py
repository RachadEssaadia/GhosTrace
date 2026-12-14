"""Temporal correlation and burst analysis for cybersecurity events."""

from typing import Any, Dict, List
import pandas as pd

from src.utils.logger import get_logger

logger = get_logger(__name__)


def analyze_temporal_patterns(
    df: pd.DataFrame,
    window_minutes: int = 60,
    burst_z_threshold: float = 2.0,
) -> Dict[str, Any]:
    """
    Detect temporal bursts, repeated entity activity, and shared infrastructure over time.
    """
    if df.empty:
        return {"bursts": [], "shared_infra_windows": [], "timeline_series": pd.DataFrame()}

    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"])
    work = work.sort_values("timestamp")

    # Bucket events into configurable time windows
    freq = f"{window_minutes}min"
    counts = work.set_index("timestamp").resample(freq).size().rename("event_count")
    mean_cnt = counts.mean()
    std_cnt = counts.std() if len(counts) > 1 else 0.0

    bursts: List[Dict[str, Any]] = []
    for ts, cnt in counts.items():
        z = (cnt - mean_cnt) / std_cnt if std_cnt > 0 else 0.0
        if z >= burst_z_threshold and cnt >= 5:
            bursts.append(
                {
                    "window_start": ts.isoformat(),
                    "event_count": int(cnt),
                    "z_score": round(float(z), 2),
                }
            )

    # Shared external infrastructure accessed by multiple distinct users within the window
    shared_infra: List[Dict[str, Any]] = []
    for col in ["destination_ip", "domain"]:
        if col not in work.columns:
            continue
        valid = work.dropna(subset=[col, "user_id"])
        grouped = valid.groupby(col).agg(
            unique_users=("user_id", "nunique"),
            event_count=("event_id", "count"),
            first_seen=("timestamp", "min"),
            last_seen=("timestamp", "max"),
        )
        suspicious_shared = grouped[grouped["unique_users"] >= 3]
        for val, row in suspicious_shared.iterrows():
            span_min = (row["last_seen"] - row["first_seen"]).total_seconds() / 60.0
            shared_infra.append(
                {
                    "entity_type": "IP" if col == "destination_ip" else "Domain",
                    "value": val,
                    "unique_users": int(row["unique_users"]),
                    "event_count": int(row["event_count"]),
                    "span_minutes": round(span_min, 2),
                }
            )

    logger.info(
        "Temporal analysis: %d burst windows, %d shared infrastructure indicators",
        len(bursts),
        len(shared_infra),
    )
    return {
        "bursts": bursts,
        "shared_infra_windows": shared_infra,
        "timeline_series": counts.reset_index(),
    }
