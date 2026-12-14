"""Campaign Correlation Engine and Transparent Risk Scoring (Original & Improved)."""

import json
from typing import Any, Dict, List
import networkx as nx
import numpy as np
import pandas as pd

from config.settings import settings
from src.utils.logger import get_logger

logger = get_logger(__name__)


def classify_risk_level(score: float) -> str:
    """Map 0-100 risk score to categorical risk level."""
    if score >= 75.0:
        return "Critical"
    if score >= 50.0:
        return "High"
    if score >= 25.0:
        return "Medium"
    return "Low"


def correlate_campaigns(
    df: pd.DataFrame,
    graph: nx.Graph,
    communities: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
    temporal_info: Dict[str, Any],
    weight_graph: float = settings.weight_graph,
    weight_anomaly: float = settings.weight_anomaly,
    weight_temporal: float = settings.weight_temporal,
    mode: str = "improved",
    min_entity_risk: float = 40.0,
    min_suspicious_entities: int = 2,
    min_events: int = 5,
    min_campaign_risk: float = 0.0,
) -> List[Dict[str, Any]]:
    """
    Correlate suspicious communities, anomalies, rule alerts, and temporal bursts
    into candidate attack campaigns with transparent risk scoring.

    mode="original": Baseline heuristic (sweeps all events touching any community node).
    mode="improved": Precision-focused correlation requiring suspicious/rare infrastructure,
                     minimum evidence thresholds, and temporal proximity.
    """
    if df.empty or not communities:
        return []

    w_sum = max(1e-6, weight_graph + weight_anomaly + weight_temporal)
    wg = weight_graph / w_sum
    wa = weight_anomaly / w_sum
    wt = weight_temporal / w_sum

    alert_entities = {a["entity_id"] for a in alerts if a.get("entity_id")}
    shared_infra_vals = {s["value"] for s in temporal_info.get("shared_infra_windows", [])}

    campaigns: List[Dict[str, Any]] = []
    camp_idx = 1

    for comm in communities:
        nodes = set(comm["nodes"])
        if comm["suspicious_entity_ratio"] < 0.15 and comm["avg_risk_score"] < 20.0:
            continue

        node_values = {n.split(":", 1)[1] for n in nodes if ":" in n}

        if mode == "original":
            mask = (
                df["user_id"].isin(node_values)
                | df["domain"].isin(node_values)
                | df["destination_ip"].isin(node_values)
            )
            sub_df = df[mask]
            if len(sub_df) < 3:
                continue
        else:
            suspicious_nodes = {
                n for n in nodes
                if (n in graph and graph.nodes[n].get("risk_score", 0.0) >= min_entity_risk)
                or (n in alert_entities)
            }
            if len(suspicious_nodes) < min_suspicious_entities:
                continue

            # Exclude internal IPs (10.x, 192.168.x, 172.16-31.x) and high-prevalence common domains
            total_ev = max(1, len(df))
            dom_freq = df["domain"].value_counts().to_dict()
            ip_freq = df["destination_ip"].value_counts().to_dict()

            susp_domains_ips = set()
            for n in suspicious_nodes:
                if ":" not in n:
                    continue
                ntype, val = n.split(":", 1)
                if ntype == "IP" and not val.startswith(("10.", "192.168.", "127.")) and (ip_freq.get(val, 0) / total_ev) < 0.015:
                    # Require either a rule alert or shared infrastructure indicator
                    if n in alert_entities or val in shared_infra_vals:
                        susp_domains_ips.add(val)
                elif ntype == "Domain" and (dom_freq.get(val, 0) / total_ev) < 0.015:
                    if n in alert_entities or val in shared_infra_vals:
                        susp_domains_ips.add(val)

            infra_mask = (
                df["domain"].isin(susp_domains_ips)
                | df["destination_ip"].isin(susp_domains_ips)
            )
            user_vals = {n.split(":", 1)[1] for n in suspicious_nodes if n.startswith("User:")}
            anom_user_mask = df["user_id"].isin(user_vals) & (df["is_anomaly"] == True)

            sub_df = df[infra_mask | anom_user_mask]
            if len(sub_df) < min_events or not susp_domains_ips:
                continue

        # 1. Graph Evidence (0-100)
        infra_hits = len(node_values & shared_infra_vals)
        alert_hits = len(nodes & alert_entities)
        graph_score = min(
            100.0,
            comm["suspicious_entity_ratio"] * 60.0 + min(25.0, infra_hits * 12.5) + min(15.0, alert_hits * 5.0),
        )

        # 2. Anomaly Evidence (0-100)
        anom_sub = sub_df[sub_df["is_anomaly"] == True]
        anom_ratio = len(anom_sub) / max(1, len(sub_df))
        mean_anom = float(anom_sub["anomaly_score"].mean()) if not anom_sub.empty else float(sub_df["anomaly_score"].mean())
        anomaly_score = min(100.0, 0.6 * mean_anom + 0.4 * (anom_ratio * 100.0))

        # 3. Temporal Evidence (0-100) computed on the campaign's own events
        ts_series = pd.to_datetime(sub_df["timestamp"])
        span_hours = max(0.0, (ts_series.max() - ts_series.min()).total_seconds() / 3600.0)
        temporal_score = min(100.0, 100.0 / (1.0 + span_hours / 6.0))

        risk_score = round(wg * graph_score + wa * anomaly_score + wt * temporal_score, 2)
        if risk_score < min_campaign_risk:
            continue
        risk_level = classify_risk_level(risk_score)
        confidence = "High" if (alert_hits >= 2 and len(anom_sub) >= 3) else ("Medium" if risk_score >= 40 else "Low")

        first_seen = pd.to_datetime(sub_df["timestamp"]).min().to_pydatetime()
        last_seen = pd.to_datetime(sub_df["timestamp"]).max().to_pydatetime()

        evidence = {
            "community_id": comm["community_id"],
            "mode": mode,
            "node_count": comm["node_count"],
            "edge_count": comm["edge_count"],
            "shared_infrastructure": sorted(list(node_values & shared_infra_vals)),
            "matched_alert_entities": sorted(list(nodes & alert_entities)),
            "anomalous_event_count": int(len(anom_sub)),
            "weights_used": {"graph": round(wg, 2), "anomaly": round(wa, 2), "temporal": round(wt, 2)},
        }

        campaigns.append(
            {
                "campaign_id": f"CAMP-{camp_idx:03d}",
                "name": f"Correlated Activity Cluster #{camp_idx}",
                "risk_score": risk_score,
                "risk_level": risk_level,
                "graph_evidence_score": round(graph_score, 2),
                "anomaly_evidence_score": round(anomaly_score, 2),
                "temporal_evidence_score": round(temporal_score, 2),
                "confidence_level": confidence,
                "investigation_status": "New",
                "first_seen": first_seen,
                "last_seen": last_seen,
                "entity_count": len(nodes),
                "event_count": len(sub_df),
                "summary": (
                    f"Cluster of {len(nodes)} connected entities across {len(sub_df)} events "
                    f"({len(anom_sub)} ML anomalies, {alert_hits} rule-alerted entities)."
                ),
                "evidence_json": json.dumps(evidence, default=str),
                "detection_methods": "Graph Community + Isolation Forest + Rule Engine + Temporal",
                "event_ids": sub_df["event_id"].tolist(),
            }
        )
        camp_idx += 1

    campaigns.sort(key=lambda c: c["risk_score"], reverse=True)
    logger.info("Correlated %d candidate campaigns (mode=%s)", len(campaigns), mode)
    return campaigns
