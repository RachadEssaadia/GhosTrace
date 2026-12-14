"""Comprehensive audit tests covering ML persistence, Graph correlation of low-risk events, and AI Agent grounding."""

import pandas as pd
import joblib

from src.data_generator.generator import SyntheticDatasetGenerator
from src.detection_engine.anomaly import AnomalyDetector, FEATURE_COLUMNS
from src.graph_engine.knowledge_graph import CyberKnowledgeGraph
from src.graph_engine.community import detect_communities
from src.ai_agent.investigator import InvestigationAgent


def test_ml_model_persistence_and_no_ground_truth_leakage():
    assert "ground_truth_label" not in FEATURE_COLUMNS
    assert "ground_truth_campaign" not in FEATURE_COLUMNS

    gen = SyntheticDatasetGenerator(seed=99)
    df = gen.generate(num_events=400, num_campaigns=1)
    detector = AnomalyDetector(contamination=0.05)
    scored_df, info = detector.fit_predict(df)

    assert "anomaly_score" in scored_df.columns
    assert scored_df["anomaly_score"].between(0.0, 100.0).all()

    # Reload saved model with joblib
    loaded = joblib.load(info["model_path"])
    assert "model" in loaded
    assert "scaler" in loaded


def test_graph_connects_individually_low_risk_events():
    """Demonstrate that several individually low-risk events connect through shared entities."""
    low_risk_events = pd.DataFrame(
        [
            {
                "event_id": "EVT-LOW-1",
                "timestamp": "2026-03-01T12:00:00",
                "event_type": "email",
                "user_id": "user_a",
                "email": "user_a@corp.internal",
                "domain": "shared-relay.xyz",
                "severity": "low",
                "status": "success",
            },
            {
                "event_id": "EVT-LOW-2",
                "timestamp": "2026-03-01T12:05:00",
                "event_type": "dns",
                "user_id": "user_b",
                "domain": "shared-relay.xyz",
                "destination_ip": "185.220.10.5",
                "severity": "low",
                "status": "success",
            },
            {
                "event_id": "EVT-LOW-3",
                "timestamp": "2026-03-01T12:10:00",
                "event_type": "network_connection",
                "user_id": "user_c",
                "destination_ip": "185.220.10.5",
                "severity": "low",
                "status": "success",
            },
        ]
    )
    kg = CyberKnowledgeGraph()
    kg.build_from_events(low_risk_events)

    # Shortest path exists between user_a and user_c via shared infrastructure
    path = kg.shortest_path("User:user_a", "User:user_c")
    assert path is not None
    assert "Domain:shared-relay.xyz" in path or "IP:185.220.10.5" in path

    centrality = kg.compute_centrality()
    assert len(centrality) > 0

    communities = detect_communities(kg.graph, min_size=3)
    assert len(communities) >= 1


def test_ai_agent_five_questions_grounded_no_api_key():
    agent = InvestigationAgent()
    campaign = {
        "campaign_id": "CAMP-001",
        "name": "Test Cluster",
        "risk_score": 82.5,
        "risk_level": "Critical",
        "graph_evidence_score": 85.0,
        "anomaly_evidence_score": 80.0,
        "temporal_evidence_score": 82.0,
        "confidence_level": "High",
        "investigation_status": "New",
        "first_seen": "2026-03-01 10:00:00",
        "last_seen": "2026-03-01 11:00:00",
        "entity_count": 5,
        "event_count": 3,
        "detection_methods": "Graph + ML + Rules",
        "evidence_json": '{"shared_infrastructure": ["evil.xyz"], "matched_alert_entities": ["Domain:evil.xyz"], "anomalous_event_count": 3}',
    }
    events = pd.DataFrame(
        [
            {"event_id": "EVT-1", "timestamp": "2026-03-01 10:00:00", "event_type": "dns", "user_id": "user_001", "domain": "evil.xyz", "destination_ip": "185.220.10.5"},
            {"event_id": "EVT-2", "timestamp": "2026-03-01 10:15:00", "event_type": "http_request", "user_id": "user_002", "domain": "evil.xyz", "destination_ip": "185.220.10.5"},
        ]
    )
    alerts = [{"alert_id": "ALT-1", "severity": "high", "title": "Suspicious Domain", "description": "evil.xyz"}]

    questions = [
        "Why was this campaign detected?",
        "Which entities connect these events?",
        "What is the strongest evidence?",
        "What happened during this timeline?",
        "Why is this campaign considered high risk?",
    ]
    for q in questions:
        ans = agent.answer_question(q, campaign, events, alerts)
        assert isinstance(ans, str) and len(ans) > 20
        assert "CAMP-001" in ans
