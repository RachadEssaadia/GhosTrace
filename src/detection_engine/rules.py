"""Configurable rule-based threat detection engine."""

import uuid
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import yaml

from config.settings import settings
from src.utils.logger import get_logger

logger = get_logger(__name__)


def load_rules(rules_path: Path | None = None) -> List[Dict[str, Any]]:
    """Load detection rules from YAML configuration."""
    path = rules_path or settings.rules_path
    if not path.exists():
        logger.warning("Rules file not found at %s", path)
        return []
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("rules", [])


def run_rule_detection(
    df: pd.DataFrame, rules: List[Dict[str, Any]] | None = None
) -> List[Dict[str, Any]]:
    """Execute enabled security rules against processed events and return alerts."""
    if df.empty:
        return []

    active_rules = [r for r in (rules or load_rules()) if r.get("enabled", True)]
    alerts: List[Dict[str, Any]] = []
    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"])

    for rule in active_rules:
        rid = rule["rule_id"]
        sev = rule.get("severity", "medium")
        thresh = rule.get("threshold", 1)

        if rid == "RULE-001":
            # Excessive authentication failures
            failed = work[
                (work["event_type"] == "authentication")
                & (work["status"].astype(str).str.lower() == "failed")
            ]
            for user, grp in failed.groupby("user_id"):
                if pd.notna(user) and len(grp) >= thresh:
                    alerts.append(
                        _make_alert(
                            rid,
                            grp.iloc[0]["event_id"],
                            f"Excessive Auth Failures: {user}",
                            sev,
                            f"User {user} had {len(grp)} failed authentication attempts.",
                            f"User:{user}",
                        )
                    )

        elif rid == "RULE-002":
            # Suspicious domain pattern
            tlds = tuple(rule.get("suspicious_tlds", [".xyz", ".top", ".tk", ".pw", ".cc", ".biz"]))
            dom_rows = work[work["domain"].notna()]
            matched = dom_rows[dom_rows["domain"].astype(str).str.lower().str.endswith(tlds)]
            for dom, grp in matched.groupby("domain"):
                alerts.append(
                    _make_alert(
                        rid,
                        grp.iloc[0]["event_id"],
                        f"Suspicious Domain: {dom}",
                        sev,
                        f"Domain {dom} matched suspicious TLD pattern ({len(grp)} events).",
                        f"Domain:{dom}",
                    )
                )

        elif rid == "RULE-003":
            # Repeated communication with rare external infrastructure
            for col, etype in [("destination_ip", "IP"), ("domain", "Domain")]:
                valid = work.dropna(subset=[col, "user_id"])
                for val, grp in valid.groupby(col):
                    if grp["user_id"].nunique() >= thresh and not str(val).startswith("10."):
                        if etype == "Domain" and str(val).endswith((".com", ".us")) and grp["severity"].isin(["low", "info"]).all():
                            continue
                        alerts.append(
                            _make_alert(
                                rid,
                                grp.iloc[0]["event_id"],
                                f"Shared External Infra: {val}",
                                sev,
                                f"{grp['user_id'].nunique()} distinct users communicated with {val} ({len(grp)} events).",
                                f"{etype}:{val}",
                            )
                        )

        elif rid == "RULE-004":
            # Unusual connection frequency
            net = work[work["event_type"].isin(["network_connection", "http_request"])]
            for src_ip, grp in net.groupby("source_ip"):
                if pd.notna(src_ip) and len(grp) >= thresh * 5:
                    alerts.append(
                        _make_alert(
                            rid,
                            grp.iloc[0]["event_id"],
                            f"High Connection Volume: {src_ip}",
                            sev,
                            f"Source IP {src_ip} initiated {len(grp)} outbound connections.",
                            f"IP:{src_ip}",
                        )
                    )

        elif rid == "RULE-005":
            # Off-hours sensitive access
            sens = work[
                (work["event_type"] == "file_access")
                & (work["timestamp"].dt.hour.isin([22, 23, 0, 1, 2, 3, 4, 5]))
            ]
            for _, row in sens.head(20).iterrows():
                alerts.append(
                    _make_alert(
                        rid,
                        row["event_id"],
                        f"Off-Hours File Access: {row.get('user_id')}",
                        sev,
                        f"File {row.get('file_path')} accessed at {row['timestamp']} UTC.",
                        f"User:{row.get('user_id')}" if pd.notna(row.get("user_id")) else None,
                    )
                )

    logger.info("Rule-based detection generated %d alerts", len(alerts))
    return alerts


def _make_alert(
    rule_id: str,
    event_id: str,
    title: str,
    severity: str,
    description: str,
    entity_id: str | None,
) -> Dict[str, Any]:
    return {
        "alert_id": f"ALT-{uuid.uuid4().hex[:10].upper()}",
        "event_id": event_id,
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "description": description,
        "entity_id": entity_id,
    }
