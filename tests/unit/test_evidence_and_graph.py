"""Evidence engine, graph view-model, investigator guard rails."""

import json

import networkx as nx
import pandas as pd
import pytest

from src.ai_agent.investigator import IPV4_RE, InvestigationAgent
from src.evidence.explainer import _densest_window_share, build_campaign_evidence, is_internal_ip, rarity_from_frequency
from src.graph_engine.graph_view import (
    build_graph, entities_for_event, events_for_entity, explain_relationship, select_subgraph, to_cytoscape,
)


def test_densest_window_regression_unit_safe():
    """Regression: an epoch-unit bug once made a 70 h spread look like 100% inside one hour."""
    ts = pd.Series(pd.date_range("2026-03-01", periods=72, freq="1h"))
    out = _densest_window_share(ts, 60)
    assert out["share"] < 0.1 and out["count"] >= 1
    burst = pd.Series(pd.date_range("2026-03-01", periods=50, freq="1min"))
    assert _densest_window_share(burst, 60)["share"] == 1.0


def test_internal_ip_and_rarity():
    assert is_internal_ip("10.1.2.3") and is_internal_ip("172.16.0.1") and is_internal_ip("192.168.1.1")
    assert not is_internal_ip("172.217.1.1") and not is_internal_ip("185.220.1.1")
    assert rarity_from_frequency(1) > rarity_from_frequency(1000)


def _mini_events():
    rows = []
    for i in range(6):  # campaign: 3 users hit rare infra
        rows.append(dict(event_id=f"E{i}", timestamp=f"2026-03-01 10:0{i}:00", event_type="dns", user_id=f"u{i % 3}", domain="evil.xyz",
                         destination_ip="185.220.1.1", source_ip="10.0.0.1", is_anomaly=True, anomaly_score=80.0, status="success"))
    for i in range(60):  # benign: 20 users, everyone uses popular.com
        rows.append(dict(event_id=f"N{i}", timestamp=f"2026-03-02 1{i % 10}:00:00", event_type="http_request", user_id=f"b{i % 20}", domain="popular.com",
                         destination_ip="8.8.8.8", source_ip="10.0.0.2", is_anomaly=False, anomaly_score=5.0, status="success"))
    return pd.DataFrame(rows)


def test_evidence_is_traceable_and_reconciles():
    ev = _mini_events()
    camp = {"campaign_id": "C1", "risk_score": 40.0, "graph_evidence_score": 40.0, "anomaly_evidence_score": 40.0, "temporal_evidence_score": 40.0,
            "evidence_json": json.dumps({"weights_used": {"graph": 0.4, "anomaly": 0.35, "temporal": 0.25}}), "event_ids": [f"E{i}" for i in range(6)]}
    out = build_campaign_evidence(camp, ev, None, [])
    assert out["score_breakdown"]["reconciles"]
    assert out["classification"].startswith("Candidate")
    shared = {e["value"]: e for e in out["shared_entities"]}
    assert "evil.xyz" in shared and not shared["evil.xyz"]["is_common_infrastructure"]
    assert shared["evil.xyz"]["org_user_share_pct"] < 20  # 3 of 23 users
    assert out["event_count"] == 6 and out["anomalies"]["count"] == 6
    json.dumps(out)  # fully JSON-serialisable
    # every statement of fact carries real evidence ids or none
    ids = set(ev["event_id"])
    for f in out["confirmed_facts"]:
        assert set(f["evidence"]) <= ids | set()


def test_graph_keeps_multiple_relationship_types():
    ents = [{"entity_id": "Domain:a.com", "entity_type": "Domain", "value": "a.com"}, {"entity_id": "IP:1.1.1.1", "entity_type": "IP", "value": "1.1.1.1"}]
    rels = [{"source_entity": "Domain:a.com", "target_entity": "IP:1.1.1.1", "relationship_type": "RESOLVES_TO", "evidence_count": 3},
            {"source_entity": "IP:1.1.1.1", "target_entity": "Domain:a.com", "relationship_type": "CONNECTED_TO", "evidence_count": 2}]
    g = build_graph(ents, rels)
    assert g.number_of_edges() == 1 and len(g.edges["Domain:a.com", "IP:1.1.1.1"]["relations"]) == 2
    assert g.edges["Domain:a.com", "IP:1.1.1.1"]["evidence_count"] == 5
    el = to_cytoscape(g)
    assert {n["data"]["id"] for n in el["nodes"]} == set(g.nodes)
    assert "RESOLVES_TO" in el["edges"][0]["data"]["rtype"]
    assert "resolved to IP" in explain_relationship("Domain:a.com", "IP:1.1.1.1", "RESOLVES_TO", 3)


def test_select_subgraph_caps_nodes_and_never_invents_edges():
    g = nx.gnm_random_graph(200, 600, seed=1)
    g = nx.relabel_nodes(g, {n: f"IP:{n}" for n in g})
    for n in g:
        g.nodes[n].update(type="IP", risk_score=float(int(n.split(":")[1]) % 100), value=n)
    sub = select_subgraph(g, ["IP"], min_risk=10, max_nodes=50)
    assert sub.number_of_nodes() <= 50
    assert all(g.has_edge(u, v) for u, v in sub.edges)
    focus = select_subgraph(g, None, focus="IP:3", depth=1, max_nodes=30)
    assert "IP:3" in focus


def test_entity_lookup_helpers():
    ev = _mini_events()
    assert len(events_for_entity(ev, "Domain:evil.xyz")) == 6
    assert "Domain:evil.xyz" in entities_for_event(ev.iloc[0].to_dict())


def test_llm_rewrite_cannot_introduce_indicators():
    agent = InvestigationAgent()
    assert agent._new_indicators("saw 1.2.3.4 and evil.xyz", "saw 1.2.3.4 and evil.xyz") == set()
    assert agent._new_indicators("saw 1.2.3.4", "saw 1.2.3.4 and 9.9.9.9 plus bad.com") == {"9.9.9.9", "bad.com"}


def test_agent_is_deterministic_without_key_and_answers_stay_grounded():
    agent = InvestigationAgent()
    assert not agent.has_llm and "no LLM" in agent.mode_label
    ev = _mini_events()
    camp = {"campaign_id": "C1", "name": "x", "risk_score": 40.0, "risk_level": "Medium", "confidence_level": "Low", "investigation_status": "New",
            "graph_evidence_score": 40.0, "anomaly_evidence_score": 40.0, "temporal_evidence_score": 40.0, "event_count": 6, "entity_count": 5,
            "first_seen": "a", "last_seen": "b", "detection_methods": "m", "evidence_json": "{}", "event_ids": [f"E{i}" for i in range(6)]}
    sev = build_campaign_evidence(camp, ev, None, [])
    cev = ev[ev.event_id.isin(camp["event_ids"])]
    known = set(ev["destination_ip"].dropna()) | set(ev["source_ip"].dropna())
    for q in ("Summarize this campaign", "Why were these events correlated?", "alternative benign explanations", "what is confirmed", "what next", "timeline"):
        ans = agent.answer_question(q, camp, cev, [], sev)
        assert set(IPV4_RE.findall(ans)) <= known, f"invented IP in answer to {q!r}"
    assert "I can only answer" in agent.answer_question("tell me a joke", camp, cev, [], sev)
