"""Cached, read-only data access for the dashboard.

All data comes from the SQLite database written by the pipeline. The bundle is cached per
database *version* (file mtime + size) so every pipeline run, status update or restore
refreshes automatically. Cached objects must be treated as immutable.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List

import networkx as nx
import pandas as pd
import streamlit as st

from config.settings import settings
from database.db import get_session, init_db
from database.models import (
    AlertRecord,
    CampaignEventRecord,
    CampaignRecord,
    DatasetRecord,
    EntityRecord,
    ModelRunRecord,
    RelationshipRecord,
)
from database.repositories import load_events_df, load_investigations, load_pipeline_runs
from src.evidence.explainer import build_campaign_evidence
from src.graph_engine.graph_view import build_graph
from src.temporal_analysis.temporal import analyze_temporal_patterns


def db_version() -> str:
    """Cheap fingerprint of the database file (changes on every commit)."""
    p = Path(settings.ghosttrace_db_path)
    if not p.exists():
        return "none"
    st_ = p.stat()
    return f"{st_.st_mtime_ns}-{st_.st_size}"


@st.cache_resource(show_spinner=False)
def _load_bundle(version: str) -> Dict[str, Any]:  # noqa: ARG001 - version is the cache key
    init_db()
    with get_session() as session:
        events = load_events_df(session)
        entities = [
            {"entity_id": e.entity_id, "entity_type": e.entity_type, "value": e.value, "first_seen": e.first_seen,
             "last_seen": e.last_seen, "occurrence_count": e.occurrence_count, "risk_score": e.risk_score}
            for e in session.query(EntityRecord).all()
        ]
        rels = [
            {"source_entity": r.source_entity, "target_entity": r.target_entity, "relationship_type": r.relationship_type,
             "confidence": r.confidence, "evidence_count": r.evidence_count}
            for r in session.query(RelationshipRecord).all()
        ]
        alerts = [
            {"alert_id": a.alert_id, "event_id": a.event_id, "rule_id": a.rule_id, "title": a.title, "severity": a.severity,
             "description": a.description, "entity_id": a.entity_id}
            for a in session.query(AlertRecord).all()
        ]
        ce: Dict[str, List[str]] = {}
        for row in session.query(CampaignEventRecord).all():
            ce.setdefault(row.campaign_id, []).append(row.event_id)
        campaigns = []
        for c in session.query(CampaignRecord).order_by(CampaignRecord.risk_score.desc()).all():
            campaigns.append(
                {
                    "campaign_id": c.campaign_id, "name": c.name, "risk_score": c.risk_score, "risk_level": c.risk_level,
                    "graph_evidence_score": c.graph_evidence_score, "anomaly_evidence_score": c.anomaly_evidence_score,
                    "temporal_evidence_score": c.temporal_evidence_score, "confidence_level": c.confidence_level,
                    "investigation_status": c.investigation_status, "first_seen": c.first_seen, "last_seen": c.last_seen,
                    "entity_count": c.entity_count, "event_count": c.event_count, "summary": c.summary,
                    "evidence_json": c.evidence_json, "detection_methods": c.detection_methods,
                    "event_ids": ce.get(c.campaign_id, []),
                }
            )
        ds = session.query(DatasetRecord).order_by(DatasetRecord.created_at.desc()).first()
        dataset = (
            {"name": ds.name, "source_type": ds.source_type, "total_records": ds.total_records, "valid_records": ds.valid_records,
             "invalid_records": ds.invalid_records, "duplicate_records": ds.duplicate_records, "created_at": ds.created_at}
            if ds else None
        )
        model_runs = [
            {"run_id": m.run_id, "model": m.model_name, "contamination": m.contamination, "total_events": m.total_events,
             "anomalies": m.anomalies_detected, "precision": m.precision, "recall": m.recall, "f1": m.f1_score, "created_at": m.created_at}
            for m in session.query(ModelRunRecord).order_by(ModelRunRecord.created_at.desc()).limit(20).all()
        ]
        runs = load_pipeline_runs(session, 100)
        investigations = load_investigations(session, 200)

    # enrich events with alert + campaign membership (for the explorer)
    if not events.empty:
        events["timestamp"] = pd.to_datetime(events["timestamp"])
        ac = pd.DataFrame(alerts)
        counts = ac["event_id"].value_counts() if not ac.empty else pd.Series(dtype=int)
        events["alert_count"] = events["event_id"].map(counts).fillna(0).astype(int)
        cmap: Dict[str, List[str]] = {}
        for c in campaigns:
            for eid in c["event_ids"]:
                cmap.setdefault(eid, []).append(c["campaign_id"])
        events["campaigns"] = events["event_id"].map(lambda e: ", ".join(cmap.get(e, [])))
        events["is_anomaly"] = events["is_anomaly"].fillna(False).astype(bool)
        events["severity"] = events["severity"].fillna("unknown").str.lower()
    graph = build_graph(entities, rels) if entities else nx.Graph()
    temporal = analyze_temporal_patterns(events, window_minutes=settings.temporal_window_minutes) if not events.empty else {}
    return {
        "events": events, "entities": entities, "relationships": rels, "alerts": alerts, "campaigns": campaigns,
        "dataset": dataset, "model_runs": model_runs, "runs": runs, "investigations": investigations,
        "graph": graph, "temporal": temporal,
    }


def bundle() -> Dict[str, Any]:
    """Current data bundle (cached per database version)."""
    return _load_bundle(db_version())


@st.cache_data(show_spinner=False, max_entries=64)
def _evidence(version: str, campaign_id: str) -> Dict[str, Any]:
    b = _load_bundle(version)
    camp = next((c for c in b["campaigns"] if c["campaign_id"] == campaign_id), None)
    if camp is None:
        return {}
    return build_campaign_evidence(camp, b["events"], b["graph"], b["alerts"], b["temporal"])


def evidence_for(campaign_id: str) -> Dict[str, Any]:
    """Structured, traceable evidence for one campaign (cached)."""
    return _evidence(db_version(), campaign_id)


def clear_caches() -> None:
    """Invalidate everything after the database changes."""
    _load_bundle.clear()
    _evidence.clear()


def has_data() -> bool:
    return not bundle()["events"].empty


def campaign_events(b: Dict[str, Any], campaign: Dict[str, Any]) -> pd.DataFrame:
    return b["events"][b["events"]["event_id"].isin(set(campaign["event_ids"]))]


def results_csv(name: str) -> pd.DataFrame:
    """Load a recorded experiment CSV from data/results (preferred) or data/exports (legacy location)."""
    for d in (settings.results_dir, settings.exports_dir):
        p = Path(d) / name
        if p.exists():
            try:
                return pd.read_csv(p)
            except (pd.errors.ParserError, pd.errors.EmptyDataError):
                return pd.DataFrame()
    return pd.DataFrame()
