"""Map GhostTrace Live windows onto the GhostTrace event contract.

Live keeps packet-window alerts. GhostTrace stores one event per source/window
with stable ids, timestamps, severity, a triage confidence, and evidence references.
Triage confidence is a fixed heuristic for analysts. It is not a probability.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional

import pandas as pd

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

ALERT_SEVERITY = {
    "PORT_SCAN_CANDIDATE": "high",
    "SYN_BURST_CANDIDATE": "high",
    "HIGH_VOLUME_ACTIVITY": "medium",
    "UNUSUAL_DNS_ACTIVITY": "medium",
}

# Labels describe capture provenance only, not a model decision.
# Window-level ground truth is unavailable for PORT_SCAN / SYN_BURST (some windows
# in those captures contain only background traffic), so they stay unlabelled (None).
CAPTURE_GROUND_TRUTH = {
    "NORMAL": "normal",
}

ALERT_TITLES = {
    "PORT_SCAN_CANDIDATE": "Live Port Scan Candidate",
    "SYN_BURST_CANDIDATE": "Live SYN Burst Candidate",
    "HIGH_VOLUME_ACTIVITY": "Live High Volume Activity",
    "UNUSUAL_DNS_ACTIVITY": "Live Unusual DNS Activity",
}

ATTACK_TYPES = {"PORT_SCAN_CANDIDATE", "SYN_BURST_CANDIDATE"}
MAX_ACTION_LENGTH = 64


def stable_event_id(scenario: str, source_ip: str, window_start: float) -> str:
    raw = f"{scenario}|{source_ip}|{int(float(window_start))}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12].upper()
    return f"LIVE-{digest}"


def stable_alert_id(scenario: str, source_ip: str, window_start: float, alert_type: str) -> str:
    raw = f"{scenario}|{source_ip}|{int(float(window_start))}|{alert_type}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12].upper()
    return f"ALT-LIVE-{digest}"


def _highest(severities: Iterable[str]) -> str:
    best = "low"
    for item in severities:
        if SEVERITY_RANK.get(item, 0) > SEVERITY_RANK.get(best, 0):
            best = item
    return best


def _triage_confidence(kinds: List[str], evidence_extracted: bool) -> float:
    if any(k in ATTACK_TYPES for k in kinds):
        return 0.84 if evidence_extracted else 0.72
    if kinds:
        return 0.55
    return 0.15


def _as_key(scenario: Any, source: Any, window: Any) -> tuple:
    return (str(scenario), str(source), float(window))


def _group_rows(frame: pd.DataFrame, kind_column: str) -> Dict[tuple, List[dict]]:
    grouped: Dict[tuple, List[dict]] = {}
    if frame is None or frame.empty:
        return grouped
    for record in frame.to_dict(orient="records"):
        key = _as_key(record.get("scenario"), record.get("src_ip"), record.get("window_start"))
        record["_kind"] = str(record.get(kind_column) or "")
        grouped.setdefault(key, []).append(record)
    return grouped


def _evidence_index(evidence: Optional[pd.DataFrame]) -> Dict[tuple, List[dict]]:
    grouped: Dict[tuple, List[dict]] = {}
    if evidence is None or evidence.empty:
        return grouped
    for record in evidence.to_dict(orient="records"):
        key = _as_key(record.get("scenario"), record.get("source_ip"), record.get("window_start"))
        grouped.setdefault(key, []).append(record)
    return grouped


def _incident_index(incidents: List[Mapping[str, Any]]) -> Dict[tuple, str]:
    index: Dict[tuple, str] = {}
    for incident in incidents or []:
        incident_id = str(incident.get("incident_id") or "")
        for event in incident.get("events") or []:
            key = _as_key(incident.get("scenario"), event.get("source_ip"), event.get("timestamp_epoch"))
            index[key] = incident_id
    return index


def events_from_windows(
    features: pd.DataFrame,
    alerts: pd.DataFrame,
    observations: pd.DataFrame,
    evidence: Optional[pd.DataFrame] = None,
    incidents: Optional[List[Mapping[str, Any]]] = None,
) -> pd.DataFrame:
    """Build a GhostTrace events frame. Malformed windows are skipped, not invented."""
    if features is None or features.empty:
        return pd.DataFrame()

    alert_groups = _group_rows(alerts, "alert_type")
    observation_groups = _group_rows(observations, "observation")
    evidence_groups = _evidence_index(evidence)
    incident_ids = _incident_index(incidents or [])
    rows: List[dict] = []

    for feature in features.to_dict(orient="records"):
        try:
            window = float(feature["window_start"])
            source = str(feature["src_ip"]).strip()
            scenario = str(feature.get("scenario") or "UNKNOWN").strip() or "UNKNOWN"
        except (TypeError, ValueError, KeyError):
            continue
        if not source or source.lower() in {"nan", "none"}:
            continue

        key = _as_key(scenario, source, window)
        alert_rows = alert_groups.get(key, [])
        observation_rows = observation_groups.get(key, [])
        evidence_rows = evidence_groups.get(key, [])
        kinds = [r["_kind"] for r in alert_rows + observation_rows if r.get("_kind")]
        attack = any(k in ATTACK_TYPES for k in kinds)
        severities = [ALERT_SEVERITY.get(k, "low") for k in kinds] or ["low"]
        extracted = any(str(r.get("evidence_status")) == "EXTRACTED" for r in evidence_rows)
        evidence_ids = [str(r.get("evidence_id")) for r in evidence_rows if r.get("evidence_id")]
        ports: List[Any] = []
        destinations: List[Any] = []
        for record in evidence_rows:
            ports.extend(record.get("observed_destination_ports") or [])
            destinations.extend(record.get("observed_destinations") or [])
        unique_destinations = sorted({str(d) for d in destinations if str(d).strip()})
        confidence = _triage_confidence(kinds, extracted)
        texts = []
        for record in alert_rows:
            if record.get("evidence"):
                texts.append(str(record["evidence"]))
        incident_id = incident_ids.get(key, "")
        capture = str(feature.get("capture_file") or "")
        summary = (
            f"scenario={scenario}; capture={capture}; "
            f"packets={feature.get('packet_count')}; syn={feature.get('tcp_syn_count')}; "
            f"syn_ports={feature.get('unique_syn_destination_ports')}; "
            f"triage_confidence={confidence:.2f}"
        )
        if texts:
            summary += "; evidence_text=" + " | ".join(texts[:3])
        if evidence_ids:
            summary += "; evidence_ids=" + ",".join(evidence_ids[:8])
        if incident_id:
            summary += f"; incident_id={incident_id}"
        if ports:
            shown = ", ".join(str(p) for p in list(dict.fromkeys(ports))[:20])
            summary += f"; ports={shown}"

        timestamp = datetime.fromtimestamp(window, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        destination = unique_destinations[0] if len(unique_destinations) == 1 else None
        action_text = " | ".join(kinds) if kinds else "BENIGN_WINDOW"
        if len(action_text) > MAX_ACTION_LENGTH:
            action_text = action_text[: MAX_ACTION_LENGTH - 3].rstrip(" |") + "..."
        rows.append(
            {
                "event_id": stable_event_id(scenario, source, window),
                "timestamp": timestamp,
                "event_type": "security_alert" if attack else "network_connection",
                "source_ip": source,
                "destination_ip": destination,
                "user_id": None,
                "email": None,
                "domain": None,
                "url": None,
                "hostname": scenario,
                "file_path": None,
                "action": action_text,
                "severity": _highest(severities),
                "status": "NEEDS_INVESTIGATION" if attack else ("REQUIRES_CONTEXT" if kinds else "benign"),
                "description": summary[:4000],
                "source_system": "ghosttrace_live",
                "ground_truth_label": CAPTURE_GROUND_TRUTH.get(scenario),
                "ground_truth_campaign": None,
                "live_confidence": confidence,
                "live_incident_id": incident_id or None,
                "live_evidence_ids": ",".join(evidence_ids),
            }
        )

    if not rows:
        return pd.DataFrame()
    frame = pd.DataFrame(rows).drop_duplicates(subset=["event_id"], keep="first")
    return frame.reset_index(drop=True)


def alerts_from_live(
    alerts: Optional[pd.DataFrame],
    events: Optional[pd.DataFrame] = None,
    evidence: Optional[pd.DataFrame] = None,
) -> List[Dict[str, Any]]:
    """Map GhostTrace Live detector alerts onto the GhostTrace AlertRecord contract.

    Every emitted alert links to a valid ``LIVE-*`` event_id when ``events`` is supplied,
    uses a deterministic SHA-256 ``alert_id``, and preserves evidence references.
    """
    if alerts is None or alerts.empty:
        return []

    valid_event_ids = (
        set(events["event_id"].astype(str))
        if events is not None and not events.empty and "event_id" in events.columns
        else None
    )
    ev_index = _evidence_index(evidence)
    out: List[Dict[str, Any]] = []
    seen: set[str] = set()

    for record in alerts.to_dict(orient="records"):
        try:
            scenario = str(record.get("scenario") or "UNKNOWN").strip() or "UNKNOWN"
            source = str(record.get("src_ip") or "").strip()
            window = float(record["window_start"])
            alert_type = str(record.get("alert_type") or "").strip()
        except (TypeError, ValueError, KeyError):
            continue
        if not source or source.lower() in {"nan", "none"} or not alert_type:
            continue

        event_id = stable_event_id(scenario, source, window)
        if valid_event_ids is not None and event_id not in valid_event_ids:
            continue

        alert_id = stable_alert_id(scenario, source, window, alert_type)
        if alert_id in seen:
            continue
        seen.add(alert_id)

        severity = ALERT_SEVERITY.get(alert_type, "medium")
        title_base = ALERT_TITLES.get(alert_type, alert_type.replace("_", " ").title())
        ev_rows = ev_index.get(_as_key(scenario, source, window), [])
        ev_ids = sorted({str(r["evidence_id"]) for r in ev_rows if r.get("evidence_id")})
        desc_parts = [f"scenario={scenario}", f"source_ip={source}"]
        if record.get("evidence"):
            desc_parts.append(str(record["evidence"]))
        if record.get("tcp_syn_count") is not None:
            desc_parts.append(f"syn={record.get('tcp_syn_count')}")
        if record.get("unique_syn_destination_ports") is not None:
            desc_parts.append(f"syn_ports={record.get('unique_syn_destination_ports')}")
        if ev_ids:
            desc_parts.append("evidence_ids=" + ",".join(ev_ids[:8]))

        out.append(
            {
                "alert_id": alert_id,
                "event_id": event_id,
                "rule_id": f"LIVE-{alert_type}"[:64],
                "title": f"{title_base}: {source} ({scenario})"[:255],
                "severity": severity,
                "description": "; ".join(desc_parts)[:4000],
                "entity_id": f"IP:{source}"[:255],
            }
        )
    return out
