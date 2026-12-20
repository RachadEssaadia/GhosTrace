
import json
from pathlib import Path
from collections import Counter

import pandas as pd

# ==========================================================
# GHOSTTRACE LIVE
# INVESTIGATION INTELLIGENCE ENGINE v0.1
# ==========================================================

BASE = Path(__file__).resolve().parents[2]

REPORTS = BASE / "reports"
EVIDENCE_FILE = REPORTS / "evidence" / "evidence_records.csv"
INCIDENTS_FILE = REPORTS / "incidents" / "incidents.json"

OUTPUT = REPORTS / "intelligence"

VERSION = "0.1"


def load_data():

    print("\n[1] Loading investigation records...")

    if not EVIDENCE_FILE.exists():
        raise FileNotFoundError(EVIDENCE_FILE)

    if not INCIDENTS_FILE.exists():
        raise FileNotFoundError(INCIDENTS_FILE)

    evidence = pd.read_csv(EVIDENCE_FILE)

    with open(INCIDENTS_FILE, "r", encoding="utf-8") as file:
        incidents = json.load(file)

    print(f"Evidence records: {len(evidence)}")
    print(f"Incidents: {len(incidents)}")

    return evidence, incidents


def assess_independence(evidence):

    print("\n[2] Assessing evidence independence...")

    required = [
        "scenario",
        "capture_file",
        "source_ip",
        "window_start",
        "matching_packets"
    ]

    for column in required:
        if column not in evidence.columns:
            raise ValueError(f"Missing column: {column}")

    # Identical observations must not be counted
    # as independent evidence.

    keys = [
        "scenario",
        "capture_file",
        "source_ip",
        "window_start",
        "matching_packets"
    ]

    evidence = evidence.copy()

    evidence["observation_group"] = (
        evidence.groupby(keys, dropna=False)
        .ngroup() + 1
    )

    evidence["independent_observation"] = (
        ~evidence.duplicated(
            subset=keys,
            keep="first"
        )
    )

    evidence["independence_status"] = (
        evidence["independent_observation"]
        .map({
            True: "UNIQUE_OBSERVATION",
            False: "DUPLICATE_OBSERVATION"
        })
    )

    return evidence


def identify_investigation_gaps(evidence, incidents):

    print("\n[3] Identifying investigation gaps...")

    gaps = []

    for _, item in evidence.iterrows():

        evidence_id = item["evidence_id"]

        if int(item["matching_packets"]) <= 0:

            gaps.append({
                "evidence_id": evidence_id,
                "gap": "NO_MATCHING_PACKETS",
                "severity": "HIGH",
                "recommendation": (
                    "Verify the capture file and "
                    "the detection time window."
                )
            })

        if not str(item["source_ip"]).strip():

            gaps.append({
                "evidence_id": evidence_id,
                "gap": "MISSING_SOURCE_IP",
                "severity": "HIGH",
                "recommendation": (
                    "Investigate missing source information."
                )
            })

        if not str(item["capture_file"]).strip():

            gaps.append({
                "evidence_id": evidence_id,
                "gap": "MISSING_CAPTURE_REFERENCE",
                "severity": "HIGH",
                "recommendation": (
                    "Recover the original packet capture."
                )
            })

        if not bool(item["independent_observation"]):

            gaps.append({
                "evidence_id": evidence_id,
                "gap": "DUPLICATE_OBSERVATION",
                "severity": "MEDIUM",
                "recommendation": (
                    "Do not count this observation "
                    "as independent evidence."
                )
            })

    for incident in incidents:

        if not incident.get("relations"):

            gaps.append({
                "evidence_id": incident["incident_id"],
                "gap": "NO_TEMPORAL_RELATIONS",
                "severity": "LOW",
                "recommendation": (
                    "Check whether additional events "
                    "exist in the original capture."
                )
            })

    return gaps


def generate_investigation_leads(evidence, incidents):

    print("\n[4] Generating investigation leads...")

    leads = []

    for incident in incidents:

        incident_id = incident["incident_id"]

        behaviors = incident.get("behavior_types", [])

        if "PORT_SCAN_CANDIDATE" in behaviors:

            leads.append({
                "incident_id": incident_id,
                "lead": "PORT_SCAN_REVIEW",
                "priority": "HIGH",
                "reason": (
                    "Port scanning behavior was detected."
                ),
                "recommended_action": (
                    "Review destination ports, connection "
                    "responses and the original packet capture."
                )
            })

        if "SYN_BURST_CANDIDATE" in behaviors:

            leads.append({
                "incident_id": incident_id,
                "lead": "SYN_ACTIVITY_REVIEW",
                "priority": "HIGH",
                "reason": (
                    "An unusual concentration of initial "
                    "TCP SYN packets was detected."
                ),
                "recommended_action": (
                    "Inspect TCP flags, connection outcomes "
                    "and traffic distribution."
                )
            })

    return leads


def main():

    OUTPUT.mkdir(parents=True, exist_ok=True)

    print("\n==============================================")
    print(" GHOSTTRACE INVESTIGATION INTELLIGENCE v0.1")
    print("==============================================")

    evidence, incidents = load_data()

    evidence = assess_independence(evidence)

    gaps = identify_investigation_gaps(
        evidence,
        incidents
    )

    leads = generate_investigation_leads(
        evidence,
        incidents
    )

    independent_count = int(
        evidence["independent_observation"].sum()
    )

    duplicate_count = len(evidence) - independent_count

    result = {
        "engine": "GhostTrace Investigation Intelligence",
        "version": VERSION,
        "status": "COMPLETED",
        "statistics": {
            "evidence_records": len(evidence),
            "independent_observations": independent_count,
            "duplicate_observations": duplicate_count,
            "incidents": len(incidents),
            "investigation_gaps": len(gaps),
            "investigation_leads": len(leads)
        },
        "gaps": gaps,
        "leads": leads,
        "interpretation": (
            "Investigation leads are recommendations "
            "for analyst review. They do not establish "
            "malicious intent or attack attribution."
        )
    }

    evidence.to_csv(
        OUTPUT / "intelligence_evidence.csv",
        index=False
    )

    with open(
        OUTPUT / "investigation_intelligence.json",
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            result,
            file,
            indent=4,
            ensure_ascii=False
        )

    with open(
        OUTPUT / "investigation_report.txt",
        "w",
        encoding="utf-8"
    ) as file:

        file.write(
            "GHOSTTRACE LIVE - INVESTIGATION REPORT\n"
            "======================================\n\n"
        )

        file.write(
            f"Evidence records: {len(evidence)}\n"
            f"Independent observations: {independent_count}\n"
            f"Duplicate observations: {duplicate_count}\n"
            f"Incidents: {len(incidents)}\n"
            f"Investigation gaps: {len(gaps)}\n"
            f"Investigation leads: {len(leads)}\n\n"
        )

        file.write("INVESTIGATION GAPS\n")
        file.write("------------------\n")

        for gap in gaps:
            file.write(
                f"\n{gap['evidence_id']} | "
                f"{gap['gap']} | {gap['severity']}\n"
                f"Action: {gap['recommendation']}\n"
            )

        file.write("\n\nINVESTIGATION LEADS\n")
        file.write("-------------------\n")

        for lead in leads:
            file.write(
                f"\n{lead['incident_id']} | "
                f"{lead['lead']} | {lead['priority']}\n"
                f"Reason: {lead['reason']}\n"
                f"Action: {lead['recommended_action']}\n"
            )

        file.write(
            "\n\nIMPORTANT:\n"
            "These results support analyst investigation.\n"
            "They do not prove malicious activity.\n"
        )

    print("\n==============================================")
    print(" INVESTIGATION INTELLIGENCE COMPLETED")
    print("==============================================")

    print(f"Independent observations: {independent_count}")
    print(f"Duplicate observations: {duplicate_count}")
    print(f"Investigation gaps: {len(gaps)}")
    print(f"Investigation leads: {len(leads)}")

    print("\nGenerated files:")
    print(OUTPUT / "intelligence_evidence.csv")
    print(OUTPUT / "investigation_intelligence.json")
    print(OUTPUT / "investigation_report.txt")

    print("\n[OK] Intelligence engine completed.")


if __name__ == "__main__":
    main()
