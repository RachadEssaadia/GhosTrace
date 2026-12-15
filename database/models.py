"""SQLAlchemy ORM models for GhostTrace persistent storage."""

from datetime import datetime
from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    DateTime,
    Text,
    Boolean,
    ForeignKey,
    Index,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class DatasetRecord(Base):
    __tablename__ = "datasets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False, unique=True)
    source_type = Column(String(50), nullable=False)  # generated, uploaded
    file_path = Column(String(512), nullable=True)
    total_records = Column(Integer, default=0)
    valid_records = Column(Integer, default=0)
    invalid_records = Column(Integer, default=0)
    duplicate_records = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)


class EventRecord(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(128), nullable=False, unique=True, index=True)
    dataset_id = Column(Integer, ForeignKey("datasets.id"), nullable=True, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    source_ip = Column(String(64), nullable=True, index=True)
    destination_ip = Column(String(64), nullable=True, index=True)
    user_id = Column(String(128), nullable=True, index=True)
    email = Column(String(255), nullable=True, index=True)
    domain = Column(String(255), nullable=True, index=True)
    url = Column(Text, nullable=True)
    hostname = Column(String(255), nullable=True, index=True)
    file_path = Column(String(512), nullable=True)
    action = Column(String(64), nullable=True)
    severity = Column(String(32), nullable=True, index=True)
    status = Column(String(32), nullable=True)
    description = Column(Text, nullable=True)
    source_system = Column(String(128), nullable=True)
    anomaly_score = Column(Float, nullable=True)
    is_anomaly = Column(Boolean, default=False, index=True)
    # Ground truth stored ONLY for evaluation, never used as model feature
    ground_truth_label = Column(String(64), nullable=True)
    ground_truth_campaign = Column(String(128), nullable=True)


class EntityRecord(Base):
    __tablename__ = "entities"

    id = Column(Integer, primary_key=True, autoincrement=True)
    entity_id = Column(String(255), nullable=False, unique=True, index=True)
    entity_type = Column(String(64), nullable=False, index=True)
    value = Column(String(512), nullable=False)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    occurrence_count = Column(Integer, default=1)
    risk_score = Column(Float, default=0.0, index=True)


class RelationshipRecord(Base):
    __tablename__ = "relationships"

    id = Column(Integer, primary_key=True, autoincrement=True)
    source_entity = Column(String(255), nullable=False, index=True)
    target_entity = Column(String(255), nullable=False, index=True)
    relationship_type = Column(String(64), nullable=False, index=True)
    timestamp = Column(DateTime, nullable=True)
    confidence = Column(Float, default=1.0)
    evidence_count = Column(Integer, default=1)

    __table_args__ = (
        Index("idx_rel_src_tgt", "source_entity", "target_entity"),
    )


class AlertRecord(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    alert_id = Column(String(128), nullable=False, unique=True, index=True)
    event_id = Column(String(128), ForeignKey("events.event_id"), nullable=True, index=True)
    rule_id = Column(String(64), nullable=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(32), nullable=False, index=True)
    description = Column(Text, nullable=True)
    entity_id = Column(String(255), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)


class CampaignRecord(Base):
    __tablename__ = "campaigns"

    id = Column(Integer, primary_key=True, autoincrement=True)
    campaign_id = Column(String(128), nullable=False, unique=True, index=True)
    name = Column(String(255), nullable=False)
    risk_score = Column(Float, nullable=False, index=True)
    risk_level = Column(String(32), nullable=False, index=True)
    graph_evidence_score = Column(Float, default=0.0)
    anomaly_evidence_score = Column(Float, default=0.0)
    temporal_evidence_score = Column(Float, default=0.0)
    confidence_level = Column(String(32), default="Medium")
    investigation_status = Column(String(64), default="New")
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    entity_count = Column(Integer, default=0)
    event_count = Column(Integer, default=0)
    summary = Column(Text, nullable=True)
    evidence_json = Column(Text, nullable=True)
    detection_methods = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class CampaignEventRecord(Base):
    __tablename__ = "campaign_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    campaign_id = Column(String(128), ForeignKey("campaigns.campaign_id"), nullable=False, index=True)
    event_id = Column(String(128), ForeignKey("events.event_id"), nullable=False, index=True)


class InvestigationRecord(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    investigation_id = Column(String(128), nullable=False, unique=True, index=True)
    campaign_id = Column(String(128), ForeignKey("campaigns.campaign_id"), nullable=False, index=True)
    mode = Column(String(32), nullable=False)  # deterministic | llm
    report_markdown = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class ModelRunRecord(Base):
    __tablename__ = "model_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(String(128), nullable=False, unique=True)
    model_name = Column(String(128), nullable=False)
    contamination = Column(Float, nullable=True)
    total_events = Column(Integer, default=0)
    anomalies_detected = Column(Integer, default=0)
    precision = Column(Float, nullable=True)
    recall = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    model_path = Column(String(512), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class DetectionRuleRecord(Base):
    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(64), nullable=False, unique=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(32), nullable=False)
    threshold = Column(Float, nullable=False)
    enabled = Column(Boolean, default=True)
    category = Column(String(64), nullable=True)


class PipelineRunRecord(Base):
    """Execution history of pipeline runs (status, parameters, timings, errors)."""

    __tablename__ = "pipeline_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(String(64), nullable=False, unique=True, index=True)
    dataset_name = Column(String(255), nullable=True)
    source_type = Column(String(50), nullable=True)
    status = Column(String(32), nullable=False, index=True)  # running | success | failed
    params_json = Column(Text, nullable=True)
    stats_json = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime, default=datetime.utcnow, index=True)
    finished_at = Column(DateTime, nullable=True)
    duration_seconds = Column(Float, nullable=True)
