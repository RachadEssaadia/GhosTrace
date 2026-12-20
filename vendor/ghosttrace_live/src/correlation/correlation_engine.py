
import json
import pandas as pd
from pathlib import Path

# ==========================================================
# GHOSTTRACE LIVE - CORRELATION ENGINE v0.2
# Event grouping + temporal correlation
# ==========================================================

BASE = Path(__file__).resolve().parents[2]

REPORTS = BASE / "reports"
OUTPUT = REPORTS / "correlation"

ALERT_FILE = REPORTS / "alerts.csv"

# Maximum time difference between two distinct events
TIME_WINDOW = 60


def load_alerts():
    """Load and normalize detector alerts."""

    if not ALERT_FILE.exists():
        print(f"[ERROR] Alerts file not found: {ALERT_FILE}")
        return pd.DataFrame()

    try:
        alerts = pd.read_csv(ALERT_FILE)
    except Exception as error:
        print(f"[ERROR] Cannot read alerts: {error}")
        return pd.DataFrame()

    if alerts.empty:
        return alerts

    # Ensure required columns exist
    required_columns = [
        "src_ip",
        "window_start",
        "alert_type",
        "scenario",
        "capture_file"
    ]

    for column in required_columns:
        if column not in alerts.columns:
            alerts[column] = "UNKNOWN"

    alerts["window_start"] = pd.to_numeric(
        alerts["window_start"],
        errors="coerce"
    )

    alerts = alerts.dropna(subset=["window_start"]).copy()

    # Normalize textual fields
    for column in ["src_ip", "alert_type", "scenario", "capture_file"]:
        alerts[column] = (
            alerts[column]
            .fillna("UNKNOWN")
            .astype(str)
            .str.strip()
        )

    alerts = alerts.reset_index(drop=True)
    alerts["alert_id"] = [
        f"A{i + 1:04d}" for i in range(len(alerts))
    ]

    return alerts


def build_events(alerts):
    """
    Group alerts belonging to the same source,
    scenario, capture and time window.

    Several detection rules can describe the same event.
    """

    if alerts.empty:
        return pd.DataFrame()

    grouping_columns = [
        "scenario",
        "capture_file",
        "src_ip",
        "window_start"
    ]

    events = []

    grouped = alerts.groupby(
        grouping_columns,
        dropna=False,
        sort=True
    )

    for index, (key, group) in enumerate(grouped, start=1):

        scenario, capture_file, src_ip, window_start = key

        alert_types = sorted(
            group["alert_type"].dropna().unique().tolist()
        )

        events.append({
            "event_id": f"E{index:04d}",
            "scenario": scenario,
            "capture_file": capture_file,
            "src_ip": src_ip,
            "window_start": float(window_start),
            "alert_count": len(group),
            "alert_types": " | ".join(alert_types),
            "alert_ids": " | ".join(group["alert_id"].tolist())
        })

    return pd.DataFrame(events)


def detect_cooccurrences(events):
    """
    Identify multiple detection rules triggered
    during the same grouped event.
    """

    results = []

    for _, event in events.iterrows():

        if event["alert_count"] > 1:

            results.append({
                "event_1": event["event_id"],
                "event_2": event["event_id"],
                "scenario": event["scenario"],
                "capture_file": event["capture_file"],
                "source_1": event["src_ip"],
                "source_2": event["src_ip"],
                "alert_types_1": event["alert_types"],
                "alert_types_2": event["alert_types"],
                "time_difference": 0.0,
                "relation": "CO_OCCURRING_BEHAVIORS",
                "status": "REQUIRES_INVESTIGATION",
                "interpretation": (
                    "Multiple detection rules triggered "
                    "in the same event window."
                )
            })

    return results


def detect_temporal_relations(events):
    """
    Compare distinct events from the same scenario
    and the same capture.

    Cross-scenario comparisons are deliberately excluded:
    separate experimental captures must not be treated
    as evidence of a coordinated attack.
    """

    results = []

    if events.empty:
        return results

    for i in range(len(events)):

        first = events.iloc[i]

        for j in range(i + 1, len(events)):

            second = events.iloc[j]

            # Only compare events from the same experiment
            if first["scenario"] != second["scenario"]:
                continue

            if first["capture_file"] != second["capture_file"]:
                continue

            time_difference = abs(
                first["window_start"] - second["window_start"]
            )

            if time_difference > TIME_WINDOW:
                continue

            # These are distinct event groups
            if first["event_id"] == second["event_id"]:
                continue

            if first["src_ip"] == second["src_ip"]:
                relation = "TEMPORAL_SAME_SOURCE"
                interpretation = (
                    "Distinct events from the same source "
                    "occurred close in time."
                )
            else:
                relation = "TEMPORAL_DIFFERENT_SOURCES"
                interpretation = (
                    "Distinct sources generated events close "
                    "in time. Additional target and network "
                    "evidence is required."
                )

            results.append({
                "event_1": first["event_id"],
                "event_2": second["event_id"],
                "scenario": first["scenario"],
                "capture_file": first["capture_file"],
                "source_1": first["src_ip"],
                "source_2": second["src_ip"],
                "alert_types_1": first["alert_types"],
                "alert_types_2": second["alert_types"],
                "time_difference": round(float(time_difference), 3),
                "relation": relation,
                "status": "REQUIRES_INVESTIGATION",
                "interpretation": interpretation
            })

    return results


def main():

    OUTPUT.mkdir(parents=True, exist_ok=True)

    print("\n========================================")
    print(" GHOSTTRACE CORRELATION ENGINE v0.2")
    print("========================================")

    # 1. Load alerts
    alerts = load_alerts()

    print(f"\n[1] Alerts loaded: {len(alerts)}")

    if alerts.empty:
        print("[INFO] No valid alerts to correlate.")
        return

    # 2. Group alerts into events
    events = build_events(alerts)

    print(f"[2] Distinct events identified: {len(events)}")

    # 3. Detect co-occurring behaviors
    cooccurrences = detect_cooccurrences(events)

    print(f"[3] Co-occurring behavior groups: {len(cooccurrences)}")

    # 4. Detect temporal relations
    temporal_relations = detect_temporal_relations(events)

    print(f"[4] Temporal relations found: {len(temporal_relations)}")

    # 5. Combine results
    all_results = cooccurrences + temporal_relations

    correlations = pd.DataFrame(all_results)

    # 6. Export event groups
    events_file = OUTPUT / "events.csv"
    events.to_csv(events_file, index=False)

    # 7. Export correlations
    correlations_file = OUTPUT / "correlations.csv"
    correlations.to_csv(correlations_file, index=False)

    # 8. Export summary
    summary = {
        "engine": "GhostTrace Live Correlation Engine",
        "version": "0.2",
        "alerts_loaded": int(len(alerts)),
        "distinct_events": int(len(events)),
        "co_occurrences": int(len(cooccurrences)),
        "temporal_relations": int(len(temporal_relations)),
        "total_relations": int(len(correlations)),
        "time_window_seconds": TIME_WINDOW,
        "status": "REQUIRES_INVESTIGATION",
        "limitations": [
            "Temporal proximity does not prove coordination.",
            "Cross-scenario correlations are excluded.",
            "Distributed attack attribution requires additional evidence.",
            "Current alerts do not provide sufficient target-level "
            "information to establish coordinated attackers."
        ]
    }

    summary_file = OUTPUT / "correlation_summary.json"

    with open(summary_file, "w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4, ensure_ascii=False)

    # 9. Console report
    print("\n----------------------------------------")
    print(" CORRELATION SUMMARY")
    print("----------------------------------------")

    print(f"Alerts loaded          : {len(alerts)}")
    print(f"Distinct events        : {len(events)}")
    print(f"Co-occurring behaviors : {len(cooccurrences)}")
    print(f"Temporal relations     : {len(temporal_relations)}")
    print(f"Total relations        : {len(correlations)}")

    print("\nGenerated files:")
    print(f"- {events_file}")
    print(f"- {correlations_file}")
    print(f"- {summary_file}")

    print("\n[OK] Correlation analysis completed.")
    print("[INFO] Relations require investigation; they do not prove an attack.")


if __name__ == "__main__":
    main()
