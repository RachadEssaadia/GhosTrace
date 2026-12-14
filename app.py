"""GhostTrace — Advanced AI-Powered Cyber Threat Intelligence Platform."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components
from pyvis.network import Network

from config.settings import settings
from dashboard.components.ui import render_kpi_card, render_section_header, render_threat_badge
from dashboard.styles.theme import DARK_CYBER_CSS
from database.db import get_session, init_db
from database.models import (
    AlertRecord,
    CampaignEventRecord,
    CampaignRecord,
    EntityRecord,
    EventRecord,
    RelationshipRecord,
)
from database.repositories import load_events_df, save_investigation
from src.ai_agent.investigator import InvestigationAgent
from src.data_generator.generator import SyntheticDatasetGenerator
from src.evaluation.evaluator import evaluate_detection_approaches
from src.graph_engine.knowledge_graph import CyberKnowledgeGraph
from src.ingestion.loader import load_events_file
from src.pipeline import run_full_pipeline
from src.reporting.exporter import (
    export_alerts_csv,
    export_campaigns_json,
    export_investigation_pdf,
)

st.set_page_config(
    page_title="GhostTrace | AI Cyber Threat Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
st.markdown(DARK_CYBER_CSS, unsafe_allow_html=True)

init_db()


def _load_db_state():
    """Load current persisted state from SQLite."""
    with get_session() as session:
        events_df = load_events_df(session)
        entities = [
            {
                "entity_id": e.entity_id,
                "entity_type": e.entity_type,
                "value": e.value,
                "occurrence_count": e.occurrence_count,
                "risk_score": e.risk_score,
            }
            for e in session.query(EntityRecord).all()
        ]
        rels = [
            {
                "source_entity": r.source_entity,
                "target_entity": r.target_entity,
                "relationship_type": r.relationship_type,
                "confidence": r.confidence,
                "evidence_count": r.evidence_count,
            }
            for r in session.query(RelationshipRecord).all()
        ]
        alerts = [
            {
                "alert_id": a.alert_id,
                "event_id": a.event_id,
                "rule_id": a.rule_id,
                "title": a.title,
                "severity": a.severity,
                "description": a.description,
                "entity_id": a.entity_id,
            }
            for a in session.query(AlertRecord).all()
        ]
        campaigns = []
        for c in session.query(CampaignRecord).order_by(CampaignRecord.risk_score.desc()).all():
            ev_ids = [
                ce.event_id
                for ce in session.query(CampaignEventRecord).filter_by(campaign_id=c.campaign_id).all()
            ]
            campaigns.append(
                {
                    "campaign_id": c.campaign_id,
                    "name": c.name,
                    "risk_score": c.risk_score,
                    "risk_level": c.risk_level,
                    "graph_evidence_score": c.graph_evidence_score,
                    "anomaly_evidence_score": c.anomaly_evidence_score,
                    "temporal_evidence_score": c.temporal_evidence_score,
                    "confidence_level": c.confidence_level,
                    "investigation_status": c.investigation_status,
                    "first_seen": c.first_seen,
                    "last_seen": c.last_seen,
                    "entity_count": c.entity_count,
                    "event_count": c.event_count,
                    "summary": c.summary,
                    "evidence_json": c.evidence_json,
                    "detection_methods": c.detection_methods,
                    "event_ids": ev_ids,
                }
            )
    return events_df, entities, rels, alerts, campaigns


def _build_nx_from_state(entities, rels) -> nx.Graph:
    g = nx.Graph()
    for e in entities:
        g.add_node(
            e["entity_id"],
            type=e["entity_type"],
            value=e["value"],
            occurrence_count=e["occurrence_count"],
            risk_score=e["risk_score"],
        )
    for r in rels:
        g.add_edge(
            r["source_entity"],
            r["target_entity"],
            relationship_type=r["relationship_type"],
            evidence_count=r["evidence_count"],
        )
    return g


# Sidebar Navigation
st.sidebar.title("🛡️ GhostTrace")
st.sidebar.caption("AI-Powered Cyber Threat Intelligence")

page = st.sidebar.radio(
    "Navigation",
    [
        "1. Executive Dashboard",
        "2. Data Management",
        "3. Threat Explorer",
        "4. Threat Intelligence Graph",
        "5. Anomaly Detection",
        "6. Campaign Investigation",
        "7. AI Investigation Assistant",
        "8. Reports & Evaluation",
        "9. Model Comparison",
    ],
)

st.sidebar.divider()
if st.sidebar.button("⚡ Load Demo & Run Pipeline", use_container_width=True):
    with st.spinner("Generating 10,000 synthetic events and running full intelligence pipeline..."):
        gen = SyntheticDatasetGenerator(seed=42)
        raw_df = gen.generate(num_events=10000, num_campaigns=2)
        gen.export_dataset(raw_df, name="ghosttrace_demo")
        res = run_full_pipeline(raw_df, dataset_name="ghosttrace_demo", source_type="generated")
        st.session_state["last_pipeline_res"] = res
    st.sidebar.success("Demo pipeline complete!")
    st.rerun()

events_df, entities, rels, alerts, campaigns = _load_db_state()

# ==============================================================================
# PAGE 1 — Executive Dashboard
# ==============================================================================
if page == "1. Executive Dashboard":
    st.title("🛡️ SOC Executive Threat Intelligence")
    if events_df.empty:
        st.info("No data loaded yet. Click **⚡ Load Demo & Run Pipeline** in the sidebar or upload data in **Data Management**.")
    else:
        max_risk = max((c["risk_score"] for c in campaigns), default=0.0)
        threat_lvl = "CRITICAL" if max_risk >= 75 else ("HIGH" if max_risk >= 50 else ("MEDIUM" if max_risk >= 25 else "LOW"))
        threat_color = "#ff4b4b" if threat_lvl == "CRITICAL" else ("#ffa726" if threat_lvl == "HIGH" else "#00e676")

        c1, c2, c3, c4, c5 = st.columns(5)
        with c1:
            render_kpi_card("Total Events", f"{len(events_df):,}", f"{len(entities):,} entities | {len(rels):,} edges")
        with c2:
            render_kpi_card("Detected Anomalies", f"{int(events_df['is_anomaly'].sum()):,}", "Isolation Forest ML", "#38bdf8")
        with c3:
            crit_alerts = sum(1 for a in alerts if a["severity"].lower() == "critical")
            render_kpi_card("Security Alerts", f"{len(alerts):,}", f"{crit_alerts} critical", "#ffa726")
        with c4:
            render_kpi_card("Suspicious Campaigns", f"{len(campaigns)}", "Correlated clusters", "#00e5ff")
        with c5:
            render_kpi_card("Threat Level", threat_lvl, f"Peak score: {max_risk}/100", threat_color)

        col_l, col_r = st.columns([3, 2])
        with col_l:
            render_section_header("Threat Activity Over Time", "📈")
            ts_df = events_df.copy()
            ts_df["timestamp"] = pd.to_datetime(ts_df["timestamp"])
            hourly = ts_df.set_index("timestamp").resample("1h").size().reset_index(name="count")
            fig = px.area(hourly, x="timestamp", y="count", template="plotly_dark", color_discrete_sequence=["#00e5ff"])
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", margin=dict(l=10, r=10, t=10, b=10))
            st.plotly_chart(fig, use_container_width=True)

        with col_r:
            render_section_header("Threat Distribution", "🎯")
            if campaigns:
                cdf = pd.DataFrame(campaigns)
                dist = cdf["risk_level"].value_counts().reset_index()
                dist.columns = ["risk_level", "count"]
                fig2 = px.pie(
                    dist,
                    names="risk_level",
                    values="count",
                    hole=0.55,
                    template="plotly_dark",
                    color="risk_level",
                    color_discrete_map={"Critical": "#ff4b4b", "High": "#ffa726", "Medium": "#ffd54f", "Low": "#00e676"},
                )
                fig2.update_layout(paper_bgcolor="rgba(0,0,0,0)", margin=dict(l=10, r=10, t=10, b=10))
                st.plotly_chart(fig2, use_container_width=True)
            else:
                st.info("No correlated campaigns detected.")

        col_b1, col_b2 = st.columns(2)
        with col_b1:
            render_section_header("Top Suspicious Entities", "🚨")
            ent_df = pd.DataFrame(entities).sort_values("risk_score", ascending=False).head(10)
            st.dataframe(ent_df[["entity_id", "entity_type", "occurrence_count", "risk_score"]], use_container_width=True)
        with col_b2:
            render_section_header("Recent Security Events", "🕒")
            recent_cols = ["event_id", "timestamp", "event_type", "user_id", "domain", "severity"]
            st.dataframe(events_df.sort_values("timestamp", ascending=False).head(10)[recent_cols], use_container_width=True)

# ==============================================================================
# PAGE 2 — Data Management
# ==============================================================================
elif page == "2. Data Management":
    st.title("🗂️ Data Management & Ingestion")
    tab1, tab2 = st.tabs(["Generate Synthetic Dataset", "Upload CSV / JSON / JSONL"])

    with tab1:
        col1, col2, col3 = st.columns(3)
        n_events = col1.number_input("Number of Events", min_value=500, max_value=50000, value=10000, step=1000)
        n_camps = col2.number_input("Coordinated Campaigns", min_value=1, max_value=5, value=2)
        seed = col3.number_input("Random Seed", min_value=1, max_value=9999, value=42)
        if st.button("Generate & Run Pipeline", type="primary"):
            with st.spinner("Generating synthetic dataset and running pipeline..."):
                gen = SyntheticDatasetGenerator(seed=int(seed))
                raw_df = gen.generate(num_events=int(n_events), num_campaigns=int(n_camps))
                gen.export_dataset(raw_df, name="ghosttrace_custom")
                res = run_full_pipeline(raw_df, dataset_name="ghosttrace_custom", source_type="generated")
                st.session_state["last_pipeline_res"] = res
            st.success(f"Processed {res['preprocessing_report'].valid_records} valid events into SQLite.")

    with tab2:
        uploaded = st.file_uploader("Upload security logs", type=["csv", "json", "jsonl"])
        if uploaded is not None:
            raw_df = load_events_file(uploaded, filename=uploaded.name)
            st.write("Raw Data Preview (first 10 rows):")
            st.dataframe(raw_df.head(10), use_container_width=True)
            if st.button("Ingest & Analyze Uploaded File", type="primary"):
                with st.spinner("Running preprocessing, graph, and detection pipeline..."):
                    res = run_full_pipeline(raw_df, dataset_name=uploaded.name, source_type="uploaded")
                    st.session_state["last_pipeline_res"] = res
                st.success("Uploaded dataset processed and stored in SQLite.")

    if "last_pipeline_res" in st.session_state:
        rep = st.session_state["last_pipeline_res"]["preprocessing_report"]
        st.subheader("Preprocessing Report")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total Records", rep.total_records)
        c2.metric("Valid Records", rep.valid_records)
        c3.metric("Invalid Records", rep.invalid_records)
        c4.metric("Duplicates Removed", rep.duplicate_records)

# ==============================================================================
# PAGE 3 — Threat Explorer
# ==============================================================================
elif page == "3. Threat Explorer":
    st.title("🔍 Threat Explorer")
    if events_df.empty:
        st.info("Load data first.")
    else:
        query = st.text_input("Search IP, Domain, URL, Email, or User ID", placeholder="e.g., user_001 or .xyz or 185.220")
        if query:
            q = query.strip().lower()
            mask = (
                events_df["source_ip"].fillna("").str.lower().str.contains(q)
                | events_df["destination_ip"].fillna("").str.lower().str.contains(q)
                | events_df["domain"].fillna("").str.lower().str.contains(q)
                | events_df["url"].fillna("").str.lower().str.contains(q)
                | events_df["email"].fillna("").str.lower().str.contains(q)
                | events_df["user_id"].fillna("").str.lower().str.contains(q)
            )
            matched = events_df[mask]
            st.write(f"Found **{len(matched)}** matching events:")
            st.dataframe(matched.head(100), use_container_width=True)
        else:
            ent_df = pd.DataFrame(entities).sort_values("risk_score", ascending=False)
            st.subheader("All Extracted Entities")
            st.dataframe(ent_df, use_container_width=True)

# ==============================================================================
# PAGE 4 — Threat Intelligence Graph
# ==============================================================================
elif page == "4. Threat Intelligence Graph":
    st.title("🕸️ Interactive Threat Intelligence Graph")
    if not entities:
        st.info("Load data first to build the knowledge graph.")
    else:
        g = _build_nx_from_state(entities, rels)
        col1, col2, col3 = st.columns(3)
        min_risk = col1.slider("Minimum Entity Risk Score", 0, 100, 30)
        all_types = sorted({d.get("type", "Unknown") for _, d in g.nodes(data=True)})
        sel_types = col2.multiselect("Entity Types", all_types, default=all_types)
        max_nodes = col3.slider("Max Nodes to Render", 20, 200, 80)

        filtered_nodes = [
            n for n, d in g.nodes(data=True)
            if d.get("risk_score", 0.0) >= min_risk and d.get("type") in sel_types
        ][:max_nodes]
        sub = g.subgraph(filtered_nodes)

        st.caption(f"Displaying {sub.number_of_nodes()} nodes and {sub.number_of_edges()} edges from NetworkX.")

        col_g, col_insp = st.columns([3, 1])
        with col_g:
            type_colors = {
                "IP": "#ff4b4b",
                "Domain": "#ffa726",
                "User": "#00e5ff",
                "URL": "#a855f7",
                "Email": "#38bdf8",
                "Hostname": "#00e676",
                "File": "#ffd54f",
            }
            net = Network(height="550px", width="100%", bgcolor="#060b14", font_color="#e2e8f0")
            for n, d in sub.nodes(data=True):
                risk = d.get("risk_score", 0.0)
                ntype = d.get("type", "Unknown")
                color = type_colors.get(ntype, "#94a3b8")
                net.add_node(n, label=d.get("value", n), title=f"{n} | Type: {ntype} | Risk: {risk}", color=color, size=14 + min(26, risk / 3.5))
            for u, v, d in sub.edges(data=True):
                net.add_edge(u, v, title=f"{d.get('relationship_type')} (evidence={d.get('evidence_count')})", color="#334155")

            html_path = settings.exports_dir / "graph_viz.html"
            net.save_graph(str(html_path))
            with open(html_path, "r", encoding="utf-8") as f:
                components.html(f.read(), height=570)

        with col_insp:
            render_section_header("Entity Inspector", "🔎")
            if filtered_nodes:
                sel_node = st.selectbox("Select Entity", filtered_nodes)
                nd = g.nodes[sel_node]
                st.write(f"**Type:** {nd.get('type')}")
                st.write(f"**Risk Score:** {nd.get('risk_score', 0.0):.1f}/100")
                st.write(f"**Occurrences:** {nd.get('occurrence_count', 1)}")
                st.write(f"**Degree:** {g.degree(sel_node)}")
                neighbors = list(g.neighbors(sel_node))[:10]
                st.write("**Connected Entities:**")
                for nb in neighbors:
                    st.caption(f"• {nb}")

# ==============================================================================
# PAGE 5 — Anomaly Detection
# ==============================================================================
elif page == "5. Anomaly Detection":
    st.title("🤖 Unsupervised ML Anomaly Detection (Isolation Forest)")
    if events_df.empty:
        st.info("Load data first.")
    else:
        anom_df = events_df[events_df["is_anomaly"] == True].sort_values("anomaly_score", ascending=False)
        c1, c2, c3 = st.columns(3)
        c1.metric("Total Scored Events", f"{len(events_df):,}")
        c2.metric("Anomalies Flagged", f"{len(anom_df):,}")
        c3.metric("Mean Anomaly Score", f"{events_df['anomaly_score'].mean():.2f}")

        fig = px.histogram(events_df, x="anomaly_score", nbins=40, template="plotly_dark", color_discrete_sequence=["#00e5ff"])
        st.plotly_chart(fig, use_container_width=True)

        st.subheader("Top Anomalous Events")
        st.dataframe(
            anom_df[["event_id", "timestamp", "event_type", "user_id", "domain", "destination_ip", "anomaly_score"]].head(100),
            use_container_width=True,
        )

# ==============================================================================
# PAGE 6 — Campaign Investigation
# ==============================================================================
elif page == "6. Campaign Investigation":
    st.title("🎯 Correlated Campaign Investigation")
    if not campaigns:
        st.info("No correlated campaigns detected yet.")
    else:
        cdf = pd.DataFrame(campaigns)
        st.dataframe(
            cdf[["campaign_id", "name", "risk_score", "risk_level", "confidence_level", "entity_count", "event_count"]],
            use_container_width=True,
        )

        sel_id = st.selectbox("Select Campaign to Investigate", [c["campaign_id"] for c in campaigns])
        camp = next(c for c in campaigns if c["campaign_id"] == sel_id)

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Risk Score", f"{camp['risk_score']} ({camp['risk_level']})")
        c2.metric("Graph Evidence", f"{camp['graph_evidence_score']}/100")
        c3.metric("Anomaly Evidence", f"{camp['anomaly_evidence_score']}/100")
        c4.metric("Temporal Evidence", f"{camp['temporal_evidence_score']}/100")

        st.write("**Summary:**", camp["summary"])
        ev_data = json.loads(camp.get("evidence_json") or "{}")
        col_e1, col_e2 = st.columns(2)
        with col_e1:
            st.subheader("Supporting Evidence & Score Breakdown")
            st.write("- **Shared Infrastructure:**", ", ".join(ev_data.get("shared_infrastructure", [])) or "None")
            st.write("- **Rule-Alerted Entities:**", ", ".join(ev_data.get("matched_alert_entities", [])) or "None")
            st.write("- **ML Anomalous Events:**", ev_data.get("anomalous_event_count", 0))
            st.info("**Alternative Benign Explanations:** Shared external infrastructure or off-hours activity may reflect legitimate CDN/cloud updates or scheduled maintenance.")
        with col_e2:
            st.subheader("Campaign Graph Subnetwork")
            g = _build_nx_from_state(entities, rels)
            camp_nodes = [n for n in g.nodes() if any(v in n for v in ev_data.get("shared_infrastructure", []))]
            if camp_nodes:
                sub = nx.ego_graph(g, camp_nodes[0], radius=1)
                net = Network(height="300px", width="100%", bgcolor="#0a0e17", font_color="#e2e8f0")
                for n, d in sub.nodes(data=True):
                    net.add_node(n, label=d.get("value", n), color="#ff4b4b" if d.get("risk_score", 0) >= 50 else "#00e5ff")
                for u, v in sub.edges():
                    net.add_edge(u, v, color="#475569")
                sub_html = settings.exports_dir / "camp_sub.html"
                net.save_graph(str(sub_html))
                with open(sub_html, "r", encoding="utf-8") as f:
                    components.html(f.read(), height=310)
            else:
                st.caption("No shared infrastructure nodes to render.")

        camp_events = events_df[events_df["event_id"].isin(camp["event_ids"])]
        st.subheader("Campaign Events Timeline")
        st.dataframe(camp_events.sort_values("timestamp").head(100), use_container_width=True)

# ==============================================================================
# PAGE 7 — AI Investigation Assistant
# ==============================================================================
elif page == "7. AI Investigation Assistant":
    st.title("🧠 AI Investigation Assistant")
    if not campaigns:
        st.info("No campaigns available to investigate.")
    else:
        agent = InvestigationAgent()
        st.caption(f"Mode: **{'LLM-Assisted (Verified Evidence)' if agent.has_llm else 'Deterministic Evidence-Based Engine (No API Key Required)'}**")

        sel_id = st.selectbox("Select Campaign", [c["campaign_id"] for c in campaigns])
        camp = next(c for c in campaigns if c["campaign_id"] == sel_id)
        camp_events = events_df[events_df["event_id"].isin(camp["event_ids"])]
        ev_set = set(camp["event_ids"])
        rel_alerts = [a for a in alerts if a.get("event_id") in ev_set]

        if st.button("Generate Full Investigation Report", type="primary"):
            inv = agent.investigate_campaign(camp, camp_events, rel_alerts)
            with get_session() as session:
                save_investigation(session, inv)
            st.session_state["current_report"] = inv["report_markdown"]
            st.session_state["current_camp_id"] = sel_id

        if "current_report" in st.session_state and st.session_state.get("current_camp_id") == sel_id:
            st.markdown(st.session_state["current_report"])

        st.divider()
        st.subheader("Ask the Investigation Assistant")
        q = st.text_input("Question", placeholder="Why was this campaign detected? / Which entities connect these events?")
        if q:
            ans = agent.answer_question(q, camp, camp_events, rel_alerts)
            st.markdown(ans)

# ==============================================================================
# PAGE 8 — Reports & Evaluation
# ==============================================================================
elif page == "8. Reports & Evaluation":
    st.title("📑 Reports & Scientific Evaluation")
    if events_df.empty:
        st.info("Load data first.")
    else:
        st.subheader("Downloadable Exports")
        col1, col2, col3 = st.columns(3)
        with col1:
            if campaigns:
                agent = InvestigationAgent()
                c0 = campaigns[0]
                c0_ev = events_df[events_df["event_id"].isin(c0["event_ids"])]
                inv = agent.investigate_campaign(c0, c0_ev, alerts)
                pdf_path = export_investigation_pdf(c0["campaign_id"], inv["report_markdown"])
                with open(pdf_path, "rb") as f:
                    st.download_button("Download Top Campaign PDF", f, file_name=pdf_path.name, mime="application/pdf")
        with col2:
            if campaigns:
                j_path = export_campaigns_json(campaigns)
                with open(j_path, "rb") as f:
                    st.download_button("Download Campaigns JSON", f, file_name=j_path.name, mime="application/json")
        with col3:
            if alerts:
                a_path = export_alerts_csv(alerts)
                with open(a_path, "rb") as f:
                    st.download_button("Download Alerts CSV", f, file_name=a_path.name, mime="text/csv")

        st.divider()
        st.subheader("Scientific Evaluation: Isolated Detection vs. Graph Correlation")
        eval_res = evaluate_detection_approaches(events_df, campaigns)
        if not eval_res.get("evaluated"):
            st.warning(eval_res.get("reason", "Not evaluated."))
        else:
            st.caption(eval_res["note"])
            a = eval_res["approach_a_isolated"]
            b = eval_res["approach_b_graph_correlation"]
            comp_df = pd.DataFrame(
                [
                    {"Approach": "A: Isolated ML (All Anomalies)", "Precision": a["precision"], "Recall": a["recall"], "F1-Score": a["f1_score"], "False Positives": a["false_positives"]},
                    {"Approach": "B: Graph Correlation (Campaigns)", "Precision": b["precision"], "Recall": b["recall"], "F1-Score": b["f1_score"], "False Positives": b["false_positives"]},
                ]
            )
            st.dataframe(comp_df, use_container_width=True)
            fig = px.bar(
                comp_df.melt(id_vars="Approach", value_vars=["Precision", "Recall", "F1-Score"]),
                x="variable",
                y="value",
                color="Approach",
                barmode="group",
                template="plotly_dark",
            )
            st.plotly_chart(fig, use_container_width=True)

# ==============================================================================
# PAGE 9 — Model Comparison
# ==============================================================================
elif page == "9. Model Comparison":
    st.title("📈 Detection Optimization & Model Comparison")
    st.caption("Compare Original Graph Correlation vs. Weighted Graph, Graph+Anomaly, and Graph+Anomaly+Temporal.")

    from src.evaluation.experiments import run_calibration_experiments

    if st.button("Run Calibration Experiments (Validation + Test)", type="primary"):
        with st.spinner("Running 4 detection configurations on validation (seed=101) and test (seed=42) datasets..."):
            st.session_state["exp_out"] = run_calibration_experiments()

    csv_path = settings.exports_dir / "experiment_results.csv"
    if "exp_out" in st.session_state:
        res_df = st.session_state["exp_out"]["results_df"]
    elif csv_path.exists():
        res_df = pd.read_csv(csv_path)
    else:
        res_df = pd.DataFrame()

    if res_df.empty:
        st.info("Click **Run Calibration Experiments** above to generate comparison metrics.")
    else:
        st.subheader("Experiment Results (Validation & Test)")
        st.dataframe(res_df, use_container_width=True)

        test_df = res_df[res_df["split"] == "test"]
        if not test_df.empty:
            st.subheader("Test Set: Precision, Recall, and F1-Score")
            fig = px.bar(
                test_df.melt(id_vars="experiment", value_vars=["precision", "recall", "f1_score"]),
                x="experiment",
                y="value",
                color="variable",
                barmode="group",
                template="plotly_dark",
            )
            st.plotly_chart(fig, use_container_width=True)
