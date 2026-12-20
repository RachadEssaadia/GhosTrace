
import json
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd

# ==========================================================
# GHOSTTRACE LIVE
# INCIDENT RECONSTRUCTION ENGINE v0.2
# Deduplication + Evidence Traceability
# ==========================================================

BASE = Path(__file__).resolve().parents[2]

REPORTS = BASE / "reports"
CORRELATION = REPORTS / "correlation"
EVIDENCE = REPORTS / "evidence"
OUTPUT = REPORTS / "incidents"

ALERT_FILE = REPORTS / "alerts.csv"
EVENT_FILE = CORRELATION / "events.csv"
CORRELATION_FILE = CORRELATION / "correlations.csv"
EVIDENCE_FILE = EVIDENCE / "evidence_records.csv"

VERSION = "0.2"


def load_csv(path, required=True):
    if not path.exists():
        if required:
            raise FileNotFoundError(f"Missing file: {path}")
        return pd.DataFrame()

    return pd.read_csv(path)


def timestamp_to_utc(value):
    try:
        return datetime.fromtimestamp(
            float(value),
            tz=timezone.utc
        ).isoformat()
    except (ValueError, TypeError, OverflowError):
        return None


def safe_int(value):
    result = pd.to_numeric(value, errors="coerce")
    return int(result) if pd.notna(result) else 0


def load_data():

    print("\n[1] Loading investigation data...")

    alerts = load_csv(ALERT_FILE)
    events = load_csv(EVENT_FILE)
    correlations = load_csv(CORRELATION_FILE, required=False)
    evidence = load_csv(EVIDENCE_FILE, required=False)

    if alerts.empty or events.empty:
        raise ValueError("Alerts or events dataset is empty.")

    required_alerts = [
        "src_ip", "window_start", "alert_type",
        "scenario", "capture_file",
        "packet_count", "tcp_syn_count"
    ]

    required_events = [
        "event_id", "scenario", "capture_file",
        "src_ip", "window_start", "alert_types"
    ]

    for column in required_alerts:
        if column not in alerts.columns:
            raise ValueError(f"Missing alert column: {column}")

    for column in required_events:
        if column not in events.columns:
            raise ValueError(f"Missing event column: {column}")

    return alerts, events, correlations, evidence


def match_evidence(event, evidence):

    if evidence.empty:
        return []

    required = [
        "evidence_id", "scenario",
        "capture_file", "source_ip", "window_start"
    ]

    if not all(column in evidence.columns for column in required):
        return []

    matched = evidence[
        (evidence["scenario"].astype(str) == str(event["scenario"]))
        & (
            evidence["capture_file"].astype(str)
            == str(event["capture_file"])
        )
        & (
            evidence["source_ip"].astype(str)
            == str(event["src_ip"])
        )
        & (
            pd.to_numeric(evidence["window_start"], errors="coerce")
            == float(event["window_start"])
        )
    ]

    results = []

    for _, item in matched.iterrows():

        results.append({
            "evidence_id": str(item["evidence_id"]),
            "alert_type": str(item["alert_type"]),
            "matching_packets": safe_int(item["matching_packets"]),
            "destination_port_count": safe_int(
                item["destination_port_count"]
            ),
            "destination_count": safe_int(
                item["destination_count"]
            ),
            "evidence_status": str(item["evidence_status"]),
            "interpretation": str(item["interpretation"])
        })

    return results


def build_incidents(alerts, events, correlations, evidence):

    print("\n[2] Reconstructing incidents...")

    incidents = []

    grouped = events.groupby(
        ["scenario", "capture_file", "src_ip"],
        dropna=False,
        sort=True
    )

    for index, (key, group) in enumerate(grouped, start=1):

        scenario, capture_file, src_ip = key

        event_ids = group["event_id"].astype(str).tolist()

        incident_id = f"INC-{index:04d}"

        incident_alerts = alerts[
            (alerts["scenario"].astype(str) == str(scenario))
            & (alerts["capture_file"].astype(str) == str(capture_file))
            & (alerts["src_ip"].astype(str) == str(src_ip))
        ].copy()

        if not correlations.empty and {
            "event_1", "event_2"
        }.issubset(correlations.columns):

            incident_correlations = correlations[
                correlations["event_1"].astype(str).isin(event_ids)
                & correlations["event_2"].astype(str).isin(event_ids)
            ].copy()

        else:
            incident_correlations = pd.DataFrame()

        timeline = []

        for _, event in group.iterrows():

            event_id = str(event["event_id"])

            event_alerts = incident_alerts[
                pd.to_numeric(
                    incident_alerts["window_start"],
                    errors="coerce"
                ) == float(event["window_start"])
            ].copy()

            alert_types = sorted(
                event_alerts["alert_type"]
                .dropna()
                .astype(str)
                .unique()
                .tolist()
            )

            # IMPORTANT:
            # Multiple alerts may describe the same packets.
            # Use maximum values, never sum duplicated metrics.

            packet_count = safe_int(
                event_alerts["packet_count"].max()
            )

            tcp_syn_count = safe_int(
                event_alerts["tcp_syn_count"].max()
            )

            evidence_records = match_evidence(event, evidence)

            evidence_ids = [
                item["evidence_id"]
                for item in evidence_records
            ]

            timeline.append({
                "event_id": event_id,
                "timestamp": timestamp_to_utc(
                    event["window_start"]
                ),
                "timestamp_epoch": float(event["window_start"]),
                "behaviors": alert_types,
                "alert_count": len(event_alerts),
                "alert_ids": str(
                    event.get("alert_ids", "")
                ).split(" | ") if pd.notna(
                    event.get("alert_ids", "")
                ) else [],
                "packet_count": packet_count,
                "tcp_syn_count": tcp_syn_count,
                "source_ip": str(src_ip),
                "evidence_ids": evidence_ids,
                "evidence_records": evidence_records,
                "status": "REQUIRES_INVESTIGATION"
            })

        timeline.sort(
            key=lambda item: item["timestamp_epoch"]
        )

        relations = []

        for _, relation in incident_correlations.iterrows():

            relations.append({
                "event_1": str(relation["event_1"]),
                "event_2": str(relation["event_2"]),
                "relation": str(relation["relation"]),
                "time_difference_seconds": float(
                    relation["time_difference"]
                ),
                "interpretation": str(
                    relation["interpretation"]
                )
            })

        all_behaviors = sorted({
            behavior
            for event in timeline
            for behavior in event["behaviors"]
        })

        all_evidence_ids = sorted({
            evidence_id
            for event in timeline
            for evidence_id in event["evidence_ids"]
        })

        incidents.append({
            "incident_id": incident_id,
            "scenario": str(scenario),
            "capture_file": str(capture_file),
            "source_ip": str(src_ip),
            "first_seen_utc": timeline[0]["timestamp"],
            "last_seen_utc": timeline[-1]["timestamp"],
            "event_count": len(timeline),
            "alert_count": len(incident_alerts),
            "behavior_types": all_behaviors,
            "evidence_count": len(all_evidence_ids),
            "evidence_ids": all_evidence_ids,
            "events": timeline,
            "relations": relations,
            "relation_count": len(relations),
            "assessment": {
                "status": "REQUIRES_INVESTIGATION",
                "confidence": "NOT_ASSESSED",
                "conclusion": (
                    "Observed behaviors were reconstructed from "
                    "detector alerts, correlation data and extracted "
                    "technical evidence. Available evidence does not "
                    "establish malicious intent or attribution."
                )
            }
        })

    return incidents


def export_timeline(incidents):

    rows = []

    for incident in incidents:

        for event in incident["events"]:

            rows.append({
                "incident_id": incident["incident_id"],
                "scenario": incident["scenario"],
                "event_id": event["event_id"],
                "timestamp_utc": event["timestamp"],
                "source_ip": event["source_ip"],
                "behaviors": " | ".join(event["behaviors"]),
                "alert_count": event["alert_count"],
                "packet_count": event["packet_count"],
                "tcp_syn_count": event["tcp_syn_count"],
                "evidence_ids": " | ".join(event["evidence_ids"]),
                "evidence_count": len(event["evidence_ids"]),
                "status": event["status"]
            })

    df = pd.DataFrame(rows)

    df.to_csv(
        OUTPUT / "incident_timeline.csv",
        index=False
    )

    return df


def generate_report(incidents):

    lines = [
        "==========================================",
        " GHOSTTRACE LIVE - INCIDENT RECONSTRUCTION",
        " VERSION 0.2",
        "==========================================",
        ""
    ]

    for incident in incidents:

        lines.extend([
            f"INCIDENT: {incident['incident_id']}",
            f"Scenario: {incident['scenario']}",
            f"Source: {incident['source_ip']}",
            f"Capture: {incident['capture_file']}",
            f"Events: {incident['event_count']}",
            f"Alerts: {incident['alert_count']}",
            f"Evidence records: {incident['evidence_count']}",
            f"Evidence IDs: {', '.join(incident['evidence_ids'])}",
            f"Relations: {incident['relation_count']}",
            "",
            "OBSERVED BEHAVIORS:"
        ])

        for behavior in incident["behavior_types"]:
            lines.append(f"- {behavior}")

        lines.extend(["", "TIMELINE:"])

        for event in incident["events"]:

            lines.extend([
                f"- {event['timestamp']} | {event['event_id']}",
                f"  Behaviors: {', '.join(event['behaviors'])}",
                f"  Alerts: {event['alert_count']}",
                f"  Packets: {event['packet_count']}",
                f"  Initial SYN: {event['tcp_syn_count']}",
                f"  Evidence: {', '.join(event['evidence_ids']) or 'None'}"
            ])

            for record in event["evidence_records"]:

                lines.extend([
                    f"    {record['evidence_id']}: "
                    f"{record['alert_type']}",
                    f"    Matching packets: {record['matching_packets']}",
                    f"    Distinct destination ports: "
                    f"{record['destination_port_count']}",
                    f"    Evidence status: {record['evidence_status']}"
                ])

        lines.extend(["", "RELATIONS:"])

        if not incident["relations"]:
            lines.append("- No temporal relations recorded.")

        for relation in incident["relations"]:
            lines.append(
                f"- {relation['event_1']} -> {relation['event_2']} "
                f"| {relation['relation']} "
                f"| {relation['time_difference_seconds']} seconds"
            )

        lines.extend([
            "",
            "ASSESSMENT:",
            incident["assessment"]["conclusion"],
            "",
            "-" * 42,
            ""
        ])

    lines.extend([
        "IMPORTANT:",
        "Evidence records are technical observations.",
        "Correlations do not independently prove coordination.",
        "Reconstructed incidents do not prove malicious activity.",
        ""
    ])

    (OUTPUT / "analyst_report.txt").write_text(
        "\n".join(lines),
        encoding="utf-8"
    )


def main():

    OUTPUT.mkdir(parents=True, exist_ok=True)

    print("\n==========================================")
    print(" GHOSTTRACE INCIDENT RECONSTRUCTION v0.2")
    print("==========================================")

    alerts, events, correlations, evidence = load_data()

    print(f"Alerts loaded: {len(alerts)}")
    print(f"Events loaded: {len(events)}")
    print(f"Relations loaded: {len(correlations)}")
    print(f"Evidence records loaded: {len(evidence)}")

    incidents = build_incidents(
        alerts, events, correlations, evidence
    )

    timeline = export_timeline(incidents)

    print(f"\n[3] Incidents reconstructed: {len(incidents)}")
    print(f"Timeline entries: {len(timeline)}")

    incidents_file = OUTPUT / "incidents.json"

    with open(incidents_file, "w", encoding="utf-8") as file:
        json.dump(
            incidents,
            file,
            indent=4,
            ensure_ascii=False
        )

    generate_report(incidents)

    summary = {
        "engine": "GhostTrace Incident Reconstruction",
        "version": VERSION,
        "alerts_loaded": len(alerts),
        "events_loaded": len(events),
        "relations_loaded": len(correlations),
        "evidence_loaded": len(evidence),
        "incidents_reconstructed": len(incidents),
        "timeline_entries": len(timeline),
        "evidence_linked": sum(
            incident["evidence_count"]
            for incident in incidents
        ),
        "status": "COMPLETED",
        "quality_controls": {
            "duplicate_metrics_prevented": True,
            "evidence_linking": "EXACT_SCENARIO_CAPTURE_SOURCE_WINDOW",
            "temporal_relations_preserved": True
        },
        "interpretation": (
            "Incident reconstruction organizes observed evidence. "
            "It does not prove malicious activity."
        )
    }

    with open(
        OUTPUT / "reconstruction_summary.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(summary, file, indent=4)

    print("\n==========================================")
    print(" RECONSTRUCTION COMPLETED")
    print("==========================================")

    print(f"Incidents: {len(incidents)}")
    print(f"Evidence linked: {summary['evidence_linked']}")

    print("\nGenerated files:")

    print(incidents_file)
    print(OUTPUT / "incident_timeline.csv")
    print(OUTPUT / "reconstruction_summary.json")
    print(OUTPUT / "analyst_report.txt")

    print("\n[OK] Incident reconstruction completed.")
    print("[INFO] All conclusions require investigation.")


if __name__ == "__main__":
    main()
