
import json
from pathlib import Path

import pandas as pd


# ==========================================================
# GHOSTTRACE LIVE v1.2
# Explainable Network Behavior Analysis
# ==========================================================

BASE = Path(__file__).resolve().parents[2]

# Current experiment: SYN Burst
# Multi-scenario input configuration
INPUT_FILES = {
    "PORT_SCAN": BASE / "dataset" / "attacks" / "port_scan" / "port_scan_enriched.csv",
    "SYN_BURST": BASE / "dataset" / "attacks" / "syn_burst" / "syn_burst_enriched.csv"
}

OUTPUT = BASE / "dataset" / "processed"
REPORTS = BASE / "reports"

WINDOW = 10

# Experimental thresholds - require calibration.
PORT_SCAN_THRESHOLD = 8
PORT_SCAN_MIN_PACKETS = 10

SYN_BURST_THRESHOLD = 20
SYN_BURST_MIN_TCP = 20
SYN_BURST_MIN_RATIO = 0.10

HIGH_VOLUME_THRESHOLD = 100

VERSION = "1.3"


def load_data(input_file):
    if not input_file.exists():
        raise FileNotFoundError(input_file)

    df = pd.read_csv(input_file)

    required = [
        "frame.time_epoch", "frame.len",
        "ip.src", "ipv6.src",
        "ip.dst", "ipv6.dst",
        "tcp.dstport", "udp.dstport",
        "tcp.flags", "dns.qry.name",
        "frame.protocols"
    ]

    for col in required:
        if col not in df.columns:
            df[col] = None

    original_count = len(df)

    df["timestamp"] = pd.to_numeric(
        df["frame.time_epoch"], errors="coerce"
    )

    df["packet_size"] = pd.to_numeric(
        df["frame.len"], errors="coerce"
    ).fillna(0)

    df["src_ip"] = df["ip.src"].fillna("").astype(str)
    df["dst_ip"] = df["ip.dst"].fillna("").astype(str)

    ipv6_src = df["ipv6.src"].fillna("").astype(str)
    ipv6_dst = df["ipv6.dst"].fillna("").astype(str)

    df.loc[df["src_ip"].str.strip() == "", "src_ip"] = ipv6_src
    df.loc[df["dst_ip"].str.strip() == "", "dst_ip"] = ipv6_dst

    df["dst_port"] = pd.to_numeric(
        df["tcp.dstport"], errors="coerce"
    ).combine_first(
        pd.to_numeric(df["udp.dstport"], errors="coerce")
    )

    df["protocols"] = df["frame.protocols"].fillna("").astype(str)
    df["dns_name"] = df["dns.qry.name"].fillna("").astype(str)
    df["tcp_flags"] = df["tcp.flags"].fillna("").astype(str)

    valid = (
        df["timestamp"].notna()
        & df["src_ip"].str.strip().ne("")
        & df["src_ip"].ne("nan")
    )

    valid_count = int(valid.sum())
    ignored_count = original_count - valid_count

    df = df.loc[valid].copy()

    if df.empty:
        raise ValueError("No valid packets found.")

    df["window"] = (
        (df["timestamp"] // WINDOW) * WINDOW
    )

    return df, original_count, valid_count, ignored_count


def is_syn_without_ack(value):
    try:
        if pd.isna(value):
            return False

        value = str(value).strip()

        if not value or value.lower() == "nan":
            return False

        flags = int(value, 16)

        return (flags & 0x02) != 0 and (flags & 0x10) == 0

    except (ValueError, TypeError):
        return False


def extract_features(df):
    rows = []

    for (src, window), group in df.groupby(["src_ip", "window"]):

        tcp = group[
            group["protocols"].str.contains(":tcp", regex=False)
        ]

        syn_packets = tcp[tcp["tcp_flags"].apply(is_syn_without_ack)].copy()

        # Preserve the original columns, even when no SYN packet exists
        syn_packets = syn_packets.reindex(columns=tcp.columns)

        syn_count = len(syn_packets)

        unique_syn_ports = int(
            syn_packets["dst_port"].nunique()
        )

        tcp_count = len(tcp)

        syn_ratio = (
            syn_count / tcp_count if tcp_count > 0 else 0
        )

        dns = group[group["dns_name"].str.strip().ne("")]

        rows.append({
            "src_ip": src,
            "window_start": window,
            "packet_count": len(group),
            "total_bytes": int(group["packet_size"].sum()),
            "average_packet_size": round(
                group["packet_size"].mean(), 2
            ),
            "unique_destinations": group["dst_ip"].nunique(),

            "unique_destination_ports": int(
                group["dst_port"].nunique()
            ),

            "unique_syn_destination_ports": unique_syn_ports,

            "tcp_packets": tcp_count,
            "tcp_syn_count": syn_count,
            "tcp_syn_ratio": round(syn_ratio, 4),

            "dns_query_count": len(dns),
            "unique_dns_domains": dns["dns_name"].nunique()
        })

    return pd.DataFrame(rows)


def analyze(features):
    alerts = []
    observations = []

    for _, row in features.iterrows():

        base = {
            "src_ip": row["src_ip"],
            "window_start": row["window_start"],
            "packet_count": row["packet_count"],
            "total_bytes": row["total_bytes"],
            "unique_destination_ports":
                row["unique_destination_ports"],
            "unique_syn_destination_ports":
                row["unique_syn_destination_ports"],
            "tcp_packets": row["tcp_packets"],
            "tcp_syn_count": row["tcp_syn_count"],
            "tcp_syn_ratio": row["tcp_syn_ratio"]
        }

        # 1. High volume observation
        if row["packet_count"] >= HIGH_VOLUME_THRESHOLD:
            observations.append({
                **base,
                "observation": "HIGH_VOLUME_ACTIVITY",
                "status": "REQUIRES_CONTEXT"
            })



        # 2. Port scan candidate
        is_port_scan = (
            row["unique_syn_destination_ports"] >= PORT_SCAN_THRESHOLD
            and row["tcp_syn_count"] >= PORT_SCAN_MIN_PACKETS
        )

        if is_port_scan:
            alerts.append({
                **base,
                "alert_type": "PORT_SCAN_CANDIDATE",
                "evidence": (
                    f"{row['unique_syn_destination_ports']} distinct "
                    "destination ports targeted by initial SYN packets"
                ),
                "status": "NEEDS_INVESTIGATION"
            })

        # 3. SYN burst candidate
        is_syn_burst = (
            row["tcp_syn_count"] >= SYN_BURST_THRESHOLD
            and row["tcp_packets"] >= SYN_BURST_MIN_TCP
            and row["tcp_syn_ratio"] >= SYN_BURST_MIN_RATIO
        )

        if is_syn_burst:
            alerts.append({
                **base,
                "alert_type": "SYN_BURST_CANDIDATE",
                "evidence": (
                    f"{row['tcp_syn_count']} initial SYN packets "
                    f"in a {WINDOW}-second window; "
                    f"SYN/TCP ratio: {row['tcp_syn_ratio']:.2%}"
                ),
                "status": "NEEDS_INVESTIGATION"
            })


        # 4. DNS activity candidate
        if (
            row["dns_query_count"] >= 20
            or row["unique_dns_domains"] >= 10
        ):
            observations.append({
                **base,
                "observation": "UNUSUAL_DNS_ACTIVITY",
                "status": "REQUIRES_CONTEXT"
            })

    return pd.DataFrame(alerts), pd.DataFrame(observations)



def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)

    print("\n====================================")
    print(f"       GHOSTTRACE LIVE v{VERSION}")
    print("       MULTI-SCENARIO DETECTION")
    print("====================================")

    all_features = []
    all_alerts = []
    all_observations = []

    total_original = 0
    total_valid = 0
    total_ignored = 0

    for scenario, input_file in INPUT_FILES.items():

        print(f"\n[1] Processing scenario: {scenario}")
        print(f"Input: {input_file}")

        df, original, valid, ignored = load_data(input_file)

        total_original += original
        total_valid += valid
        total_ignored += ignored

        print(f"Original packets: {original}")
        print(f"Valid packets: {valid}")
        print(f"Ignored packets: {ignored}")

        print("\n[2] Extracting features...")

        features = extract_features(df)
        features["scenario"] = scenario
        all_features.append(features)

        print(f"Feature groups: {len(features)}")

        print("\n[3] Detecting behaviors...")

        alerts, observations = analyze(features)

        if not alerts.empty:
            alerts["scenario"] = scenario
            alerts["capture_file"] = input_file.name
            all_alerts.append(alerts)

        if not observations.empty:
            observations["scenario"] = scenario
            observations["capture_file"] = input_file.name
            all_observations.append(observations)

        print(f"Alerts: {len(alerts)}")
        print(f"Observations: {len(observations)}")

    # Merge results from all scenarios
    features = pd.concat(all_features, ignore_index=True)

    alerts = (
        pd.concat(all_alerts, ignore_index=True)
        if all_alerts else pd.DataFrame()
    )

    observations = (
        pd.concat(all_observations, ignore_index=True)
        if all_observations else pd.DataFrame()
    )

    # Save combined results
    features.to_csv(
        OUTPUT / "network_features.csv",
        index=False
    )

    alerts.to_csv(
        REPORTS / "alerts.csv",
        index=False
    )

    observations.to_csv(
        REPORTS / "observations.csv",
        index=False
    )

    summary = {
        "engine": "GhostTrace Live",
        "version": VERSION,
        "scenarios_processed": list(INPUT_FILES.keys()),
        "original_packets": total_original,
        "valid_packets": total_valid,
        "ignored_packets": total_ignored,
        "feature_groups": len(features),
        "alerts_count": len(alerts),
        "observations_count": len(observations),
        "window_seconds": WINDOW,
        "detection_types": [
            "PORT_SCAN_CANDIDATE",
            "SYN_BURST_CANDIDATE",
            "HIGH_VOLUME_ACTIVITY",
            "UNUSUAL_DNS_ACTIVITY"
        ],
        "interpretation": (
            "Candidate behaviors require investigation. "
            "Correlations do not independently prove coordinated attacks."
        )
    }

    with open(
        REPORTS / "analysis_summary.json",
        "w",
        encoding="utf-8"
    ) as f:
        json.dump(summary, f, indent=4)

    print("\n====================================")
    print(" MULTI-SCENARIO ANALYSIS COMPLETED")
    print("====================================")

    print(f"Total packets: {total_original}")
    print(f"Valid packets: {total_valid}")
    print(f"Feature groups: {len(features)}")
    print(f"Total alerts: {len(alerts)}")
    print(f"Total observations: {len(observations)}")

    if not alerts.empty:
        print("\nDetected alert types:")
        print(alerts["alert_type"].value_counts().to_string())

        print("\nAlerts by scenario:")
        print(alerts.groupby(
            ["scenario", "alert_type"]
        ).size().to_string())

    print("\nGenerated files:")
    print(OUTPUT / "network_features.csv")
    print(REPORTS / "alerts.csv")
    print(REPORTS / "observations.csv")
    print(REPORTS / "analysis_summary.json")


if __name__ == "__main__":
    main()
