"""Repository layer for CRUD operations on GhostTrace SQLite tables."""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional
import pandas as pd
from sqlalchemy.orm import Session

from database.models import (
    AlertRecord,
    CampaignEventRecord,
    CampaignRecord,
    DatasetRecord,
    DetectionRuleRecord,
    EntityRecord,
    EventRecord,
    InvestigationRecord,
    ModelRunRecord,
    PipelineRunRecord,
    RelationshipRecord,
)


def clear_analysis_tables(session: Session) -> None:
    """Clear derived analysis tables before re-running pipeline."""
    session.query(CampaignEventRecord).delete()
    session.query(InvestigationRecord).delete()
    session.query(CampaignRecord).delete()
    session.query(AlertRecord).delete()
    session.query(RelationshipRecord).delete()
    session.query(EntityRecord).delete()


def save_dataset_record(session: Session, info: Dict[str, Any]) -> DatasetRecord:
    """Create or update a dataset metadata record."""
    existing = session.query(DatasetRecord).filter_by(name=info["name"]).first()
    if existing:
        for k, v in info.items():
            setattr(existing, k, v)
        return existing
    rec = DatasetRecord(**info)
    session.add(rec)
    session.flush()
    return rec


def bulk_insert_events(session: Session, df: pd.DataFrame, dataset_id: Optional[int] = None) -> int:
    """Insert processed events DataFrame into SQLite."""
    session.query(EventRecord).delete()
    records = []
    for _, row in df.iterrows():
        records.append(
            EventRecord(
                event_id=str(row["event_id"]),
                dataset_id=dataset_id,
                timestamp=pd.to_datetime(row["timestamp"]).to_pydatetime(),
                event_type=str(row["event_type"]),
                source_ip=_clean_str(row.get("source_ip")),
                destination_ip=_clean_str(row.get("destination_ip")),
                user_id=_clean_str(row.get("user_id")),
                email=_clean_str(row.get("email")),
                domain=_clean_str(row.get("domain")),
                url=_clean_str(row.get("url")),
                hostname=_clean_str(row.get("hostname")),
                file_path=_clean_str(row.get("file_path")),
                action=_clean_str(row.get("action")),
                severity=_clean_str(row.get("severity")),
                status=_clean_str(row.get("status")),
                description=_clean_str(row.get("description")),
                source_system=_clean_str(row.get("source_system")),
                anomaly_score=float(row["anomaly_score"]) if pd.notna(row.get("anomaly_score")) else None,
                is_anomaly=bool(row.get("is_anomaly", False)),
                ground_truth_label=_clean_str(row.get("ground_truth_label")),
                ground_truth_campaign=_clean_str(row.get("ground_truth_campaign")),
            )
        )
    session.bulk_save_objects(records)
    return len(records)


def load_events_df(session: Session) -> pd.DataFrame:
    """Load all events from SQLite into a Pandas DataFrame."""
    rows = session.query(EventRecord).all()
    if not rows:
        return pd.DataFrame()
    data = [
        {
            "event_id": r.event_id,
            "timestamp": r.timestamp,
            "event_type": r.event_type,
            "source_ip": r.source_ip,
            "destination_ip": r.destination_ip,
            "user_id": r.user_id,
            "email": r.email,
            "domain": r.domain,
            "url": r.url,
            "hostname": r.hostname,
            "file_path": r.file_path,
            "action": r.action,
            "severity": r.severity,
            "status": r.status,
            "description": r.description,
            "source_system": r.source_system,
            "anomaly_score": r.anomaly_score,
            "is_anomaly": r.is_anomaly,
            "ground_truth_label": r.ground_truth_label,
            "ground_truth_campaign": r.ground_truth_campaign,
        }
        for r in rows
    ]
    return pd.DataFrame(data)


def save_entities(session: Session, entities: List[Dict[str, Any]]) -> None:
    """Persist entity nodes."""
    session.query(EntityRecord).delete()
    objs = [EntityRecord(**e) for e in entities]
    session.bulk_save_objects(objs)


def save_relationships(session: Session, rels: List[Dict[str, Any]]) -> None:
    """Persist entity relationships."""
    session.query(RelationshipRecord).delete()
    objs = [RelationshipRecord(**r) for r in rels]
    session.bulk_save_objects(objs)


def save_alerts(session: Session, alerts: List[Dict[str, Any]]) -> None:
    """Persist generated security alerts."""
    session.query(AlertRecord).delete()
    objs = [AlertRecord(**a) for a in alerts]
    session.bulk_save_objects(objs)


def save_campaigns(session: Session, campaigns: List[Dict[str, Any]]) -> None:
    """Persist correlated campaigns and their event links."""
    session.query(CampaignEventRecord).delete()
    session.query(CampaignRecord).delete()
    for c in campaigns:
        event_ids = c.pop("event_ids", [])
        if isinstance(c.get("evidence_json"), (dict, list)):
            c["evidence_json"] = json.dumps(c["evidence_json"], default=str)
        rec = CampaignRecord(**c)
        session.add(rec)
        for eid in event_ids:
            session.add(CampaignEventRecord(campaign_id=c["campaign_id"], event_id=eid))


def save_investigation(session: Session, inv: Dict[str, Any]) -> None:
    """Persist an AI investigation report."""
    session.add(InvestigationRecord(**inv))


def save_model_run(session: Session, run: Dict[str, Any]) -> None:
    """Persist ML model run metrics."""
    session.add(ModelRunRecord(**run))


def sync_detection_rules(session: Session, rules: List[Dict[str, Any]]) -> None:
    """Sync YAML detection rules into SQLite."""
    for r in rules:
        existing = session.query(DetectionRuleRecord).filter_by(rule_id=r["rule_id"]).first()
        if existing:
            existing.name = r["name"]
            existing.description = r.get("description")
            existing.severity = r["severity"]
            existing.threshold = float(r.get("threshold", 1))
            existing.enabled = bool(r.get("enabled", True))
            existing.category = r.get("category")
        else:
            session.add(
                DetectionRuleRecord(
                    rule_id=r["rule_id"],
                    name=r["name"],
                    description=r.get("description"),
                    severity=r["severity"],
                    threshold=float(r.get("threshold", 1)),
                    enabled=bool(r.get("enabled", True)),
                    category=r.get("category"),
                )
            )


def _clean_str(val: Any) -> Optional[str]:
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return None
    s = str(val).strip()
    return s if s and s.lower() != "nan" and s.lower() != "none" else None


# ---------------------------------------------------------------------------
# Pipeline run history
# ---------------------------------------------------------------------------
def start_pipeline_run(session: Session, run_id: str, dataset_name: str, source_type: str, params: Dict[str, Any]) -> None:
    """Record the start of a pipeline run."""
    session.add(
        PipelineRunRecord(
            run_id=run_id,
            dataset_name=dataset_name,
            source_type=source_type,
            status="running",
            params_json=json.dumps(params, default=str),
            started_at=datetime.utcnow(),
        )
    )


def finish_pipeline_run(
    session: Session,
    run_id: str,
    status: str,
    stats: Optional[Dict[str, Any]] = None,
    error_message: Optional[str] = None,
) -> None:
    """Mark a pipeline run as finished (success | failed) with stats or an error."""
    rec = session.query(PipelineRunRecord).filter_by(run_id=run_id).first()
    if rec is None:
        return
    rec.status = status
    rec.finished_at = datetime.utcnow()
    rec.duration_seconds = (rec.finished_at - rec.started_at).total_seconds() if rec.started_at else None
    rec.stats_json = json.dumps(stats or {}, default=str)
    rec.error_message = (error_message or "")[:2000] or None


def load_pipeline_runs(session: Session, limit: int = 50) -> List[Dict[str, Any]]:
    """Return the most recent pipeline runs, newest first."""
    rows = session.query(PipelineRunRecord).order_by(PipelineRunRecord.started_at.desc()).limit(limit).all()
    out: List[Dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "run_id": r.run_id,
                "dataset": r.dataset_name,
                "source": r.source_type,
                "status": r.status,
                "started_at": r.started_at,
                "duration_s": round(r.duration_seconds, 2) if r.duration_seconds is not None else None,
                "params": json.loads(r.params_json) if r.params_json else {},
                "stats": json.loads(r.stats_json) if r.stats_json else {},
                "error": r.error_message,
            }
        )
    return out


def load_investigations(session: Session, limit: int = 100) -> List[Dict[str, Any]]:
    """Return previously saved investigations, newest first."""
    rows = session.query(InvestigationRecord).order_by(InvestigationRecord.created_at.desc()).limit(limit).all()
    return [
        {
            "investigation_id": r.investigation_id,
            "campaign_id": r.campaign_id,
            "mode": r.mode,
            "report_markdown": r.report_markdown,
            "created_at": r.created_at,
        }
        for r in rows
    ]


ANALYST_STATUSES = ["New", "Under Investigation", "Confirmed Malicious", "False Positive"]


def update_campaign_status(session: Session, campaign_id: str, status: str) -> bool:
    """Persist the analyst disposition of a campaign. Only whitelisted statuses are accepted."""
    if status not in ANALYST_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Allowed: {ANALYST_STATUSES}")
    rec = session.query(CampaignRecord).filter_by(campaign_id=campaign_id).first()
    if rec is None:
        return False
    rec.investigation_status = status
    return True
