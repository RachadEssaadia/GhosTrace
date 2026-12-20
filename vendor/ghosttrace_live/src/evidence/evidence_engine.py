
import json
import hashlib
import pandas as pd
from pathlib import Path

# ==========================================================
# GHOSTTRACE LIVE
# EVIDENCE INTELLIGENCE ENGINE v0.2
# Evidence extraction + quality assessment
# ==========================================================

BASE = Path(__file__).resolve().parents[2]

ALERTS_FILE = BASE / "reports" / "alerts.csv"
EVENTS_FILE = BASE / "reports" / "correlation" / "events.csv"
INCIDENTS_FILE = BASE / "reports" / "incidents" / "incidents.json"

OUTPUT = BASE / "reports" / "evidence"

SCENARIOS = {
    "PORT_SCAN": BASE / "dataset" / "attacks" / "port_scan" / "port_scan_enriched.csv",
    "SYN_BURST": BASE / "dataset" / "attacks" / "syn_burst" / "syn_burst_enriched.csv"
}

VERSION = "0.2"


def read_csv(path):
    if not path.exists():
        raise FileNotFoundError(f"Missing file: {path}")
    return pd.read_csv(path)


def load_investigation_data():

    alerts = read_csv(ALERTS_FILE)
    events = read_csv(EVENTS_FILE)

    incidents = []

    if INCIDENTS_FILE.exists():
        with open(INCIDENTS_FILE, "r", encoding="utf-8") as file:
            incidents = json.load(file)

    return alerts, events, incidents


def assess_quality(record):

    score = 0
    checks = {}

    checks["matching_packets"] = record["matching_packets"] > 0
    checks["valid_source"] = bool(record["source_ip"])
    checks["valid_capture"] = bool(record["capture_file"])
    checks["valid_scenario"] = record["scenario"] in SCENARIOS
    checks["valid_time_window"] = (
        record["window_end"] > record["window_start"]
    )
    checks["destination_data"] = (
        record["destination_count"] > 0
        or record["destination_port_count"] > 0
    )

    weights = {
        "matching_packets": 30,
        "valid_source": 15,
        "valid_capture": 15,
        "valid_scenario": 10,
        "valid_time_window": 10,
        "destination_data": 20
    }

    for check, passed in checks.items():
        if passed:
            score += weights[check]

    if record["matching_packets"] == 0:
        quality = "INSUFFICIENT"
    elif score >= 90:
        quality = "HIGH"
    elif score >= 70:
        quality = "MEDIUM"
    else:
        quality = "LOW"

    return score, quality, checks


def extract_evidence(alerts):

    evidence = []
    cache = {}

    for _, alert in alerts.iterrows():

        scenario = str(alert["scenario"])
        capture = SCENARIOS.get(scenario)

        if capture is None or not capture.exists():
            continue

        if capture not in cache:
            cache[capture] = pd.read_csv(capture)

        df = cache[capture]

        source = str(alert["src_ip"])
        timestamp = float(alert["window_start"])

        start = timestamp
        end = timestamp + 10

        packet_time = pd.to_numeric(
            df["frame.time_epoch"], errors="coerce"
        )

        ipv4 = df["ip.src"].fillna("").astype(str)
        ipv6 = df["ipv6.src"].fillna("").astype(str)

        src_column = ipv4.where(ipv4.str.strip() != "", ipv6)

        matching = df[
            (src_column == source)
            & (packet_time >= start)
            & (packet_time < end)
        ].copy()

        tcp_ports = pd.to_numeric(
            matching["tcp.dstport"], errors="coerce"
        ).dropna().astype(int)

        udp_ports = pd.to_numeric(
            matching["udp.dstport"], errors="coerce"
        ).dropna().astype(int)

        all_ports = pd.concat([tcp_ports, udp_ports])

        destinations = matching["ip.dst"].dropna().astype(str)
        ipv6_destinations = matching["ipv6.dst"].dropna().astype(str)

        unique_destinations = sorted(
            set(destinations) | set(ipv6_destinations)
        )

        port_list = sorted(all_ports.unique().tolist())

        # Stable fingerprint for identifying duplicate observations.
        fingerprint_data = (
            f"{scenario}|{capture.name}|{source}|"
            f"{start}|{end}|{len(matching)}|{port_list}"
        )

        fingerprint = hashlib.sha256(
            fingerprint_data.encode("utf-8")
        ).hexdigest()

        record = {
            "evidence_id": f"EV-{len(evidence) + 1:04d}",
            "alert_type": str(alert["alert_type"]),
            "scenario": scenario,
            "capture_file": capture.name,
            "source_ip": source,
            "window_start": start,
            "window_end": end,
            "matching_packets": len(matching),
            "observed_destination_ports": port_list,
            "destination_port_count": len(port_list),
            "observed_destinations": unique_destinations,
            "destination_count": len(unique_destinations),
            "fingerprint": fingerprint,
            "evidence_status": (
                "EXTRACTED" if len(matching) > 0 else "NO_MATCH"
            ),
            "interpretation": (
                "Technical observations extracted from the "
                "corresponding experimental capture."
            )
        }

        score, quality, checks = assess_quality(record)

        record["quality_score"] = score
        record["quality_level"] = quality
        record["quality_checks"] = json.dumps(checks)

        evidence.append(record)

    result = pd.DataFrame(evidence)

    if not result.empty:
        result["duplicate_group"] = (
            result.groupby("fingerprint").ngroup() + 1
        )
        result["duplicate_count"] = (
            result.groupby("fingerprint")["evidence_id"]
            .transform("count")
        )
        result["is_duplicate"] = result.duplicated(
            subset=["fingerprint"], keep="first"
        )
    else:
        result["duplicate_group"] = pd.Series(dtype=int)
        result["duplicate_count"] = pd.Series(dtype=int)
        result["is_duplicate"] = pd.Series(dtype=bool)

    return result


def generate_report(evidence):

    lines = [
        "==============================================",
        " GHOSTTRACE EVIDENCE QUALITY REPORT",
        " VERSION 0.2",
        "==============================================",
        ""
    ]

    for _, item in evidence.iterrows():

        lines.extend([
            f"EVIDENCE: {item['evidence_id']}",
            f"Scenario: {item['scenario']}",
            f"Alert: {item['alert_type']}",
            f"Source: {item['source_ip']}",
            f"Matching packets: {item['matching_packets']}",
            f"Destination ports: {item['destination_port_count']}",
            f"Destinations: {item['destination_count']}",
            f"Quality score: {item['quality_score']}/100",
            f"Quality level: {item['quality_level']}",
            f"Duplicate count: {item['duplicate_count']}",
            f"Duplicate: {item['is_duplicate']}",
            "",
            "QUALITY CHECKS:"
        ])

        checks = json.loads(item["quality_checks"])

        for name, passed in checks.items():
            lines.append(
                f"- {name}: {'PASS' if passed else 'FAIL'}"
            )

        lines.extend(["", "-" * 45, ""])

    lines.extend([
        "IMPORTANT:",
        "Quality scores evaluate data completeness only.",
        "They do not represent attack probabilities.",
        "Duplicate observations must not be counted as",
        "independent evidence of malicious activity."
    ])

    (OUTPUT / "evidence_quality_report.txt").write_text(
        "\n".join(lines),
        encoding="utf-8"
    )


def main():

    OUTPUT.mkdir(parents=True, exist_ok=True)

    print("\n==============================================")
    print(" GHOSTTRACE EVIDENCE INTELLIGENCE ENGINE v0.2")
    print("==============================================")

    print("\n[1] Loading investigation data...")

    alerts, events, incidents = load_investigation_data()

    print(f"Alerts: {len(alerts)}")
    print(f"Events: {len(events)}")
    print(f"Incidents: {len(incidents)}")

    print("\n[2] Extracting technical evidence...")

    evidence = extract_evidence(alerts)

    print(f"Evidence records: {len(evidence)}")

    if evidence.empty:
        print("[WARNING] No evidence could be extracted.")

    print("\n[3] Assessing evidence quality...")

    if not evidence.empty:
        print("\nQuality distribution:")
        print(evidence["quality_level"].value_counts().to_string())

        print("\nDuplicate observations:")
        print(int(evidence["is_duplicate"].sum()))

        print("\nAverage quality score:")
        print(round(evidence["quality_score"].mean(), 2))

    evidence_file = OUTPUT / "evidence_records.csv"
    evidence.to_csv(evidence_file, index=False)

    generate_report(evidence)

    summary = {
        "engine": "GhostTrace Evidence Intelligence Engine",
        "version": VERSION,
        "alerts_loaded": len(alerts),
        "events_loaded": len(events),
        "incidents_loaded": len(incidents),
        "evidence_records": len(evidence),
        "unique_observation_groups": (
            int(evidence["fingerprint"].nunique())
            if not evidence.empty else 0
        ),
        "duplicate_observations": (
            int(evidence["is_duplicate"].sum())
            if not evidence.empty else 0
        ),
        "average_quality_score": (
            round(float(evidence["quality_score"].mean()), 2)
            if not evidence.empty else None
        ),
        "quality_distribution": (
            evidence["quality_level"].value_counts().to_dict()
            if not evidence.empty else {}
        ),
        "status": "COMPLETED",
        "interpretation": (
            "Quality scores measure technical data completeness. "
            "They do not establish malicious intent or attack probability."
        )
    }

    summary_file = OUTPUT / "evidence_summary.json"

    with open(summary_file, "w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4, ensure_ascii=False)

    print("\n==============================================")
    print(" EVIDENCE INTELLIGENCE COMPLETED")
    print("==============================================")

    print(f"CSV: {evidence_file}")
    print(f"JSON: {summary_file}")
    print(f"Report: {OUTPUT / 'evidence_quality_report.txt'}")


if __name__ == "__main__":
    main()
