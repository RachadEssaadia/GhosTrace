"""Page 4: Campaign Discovery workspace (candidate vs confirmed)."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard import data_access as da
from dashboard import nav
from dashboard.components.graph_component import threat_graph
from dashboard.components.ui import esc, kpi_card, note, page_header, panel_title, risk_badge, status_badge, style_fig
from dashboard.styles.theme import COLORS, RISK_COLORS
from dashboard.views.threat_graph import _campaign_entities
from database.db import get_session
from database.repositories import ANALYST_STATUSES, update_campaign_status
from src.graph_engine.graph_view import to_cytoscape

STATUS_LABEL = {"New": "Candidate", "Under Investigation": "Candidate (investigating)", "Confirmed Malicious": "CONFIRMED ATTACK", "False Positive": "Dismissed"}


def render() -> None:
    b = da.bundle()
    camps = b["campaigns"]
    page_header("Campaign Discovery", "Clusters of events GhostTrace believes may belong together. Every cluster is a CANDIDATE until an analyst confirms it.")
    if not camps:
        note("No candidate campaign found. Run the pipeline from Data & Pipeline.", "warn")
        return
    note("Candidate ≠ confirmed attack. Correlation can group harmless activity (e.g. popular services). Use Evidence & Explainability to judge each cluster, then record your decision in the Disposition tab.", "warn")

    f1, f2, f3 = st.columns(3)
    lv = f1.multiselect("Risk level", ["Critical", "High", "Medium", "Low"], placeholder="All")
    stt = f2.multiselect("Analyst status", ANALYST_STATUSES, placeholder="All")
    min_ev = f3.slider("Minimum events", 0, max(c["event_count"] for c in camps), 0)
    shown = [c for c in camps if (not lv or c["risk_level"] in lv) and (not stt or c["investigation_status"] in stt) and c["event_count"] >= min_ev]
    df = pd.DataFrame([{
        "Campaign": c["campaign_id"], "Risk": c["risk_score"], "Level": c["risk_level"], "Events": c["event_count"], "Entities": c["entity_count"],
        "Span (h)": round((c["last_seen"] - c["first_seen"]).total_seconds() / 3600, 1) if c["first_seen"] else None,
        "Confidence": c["confidence_level"], "Status": STATUS_LABEL.get(c["investigation_status"], "Candidate"), "Methods": c["detection_methods"],
    } for c in shown])
    st.dataframe(df, width="stretch", hide_index=True, height=min(380, 45 + 35 * len(df)),
                 column_config={"Risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%.1f")})
    if not shown:
        return

    camp = nav.campaign_selector(shown, "camp_sel", "Open campaign")
    cid = camp["campaign_id"]
    ev = da.evidence_for(cid)
    cev = da.campaign_events(b, camp)
    t = ev["temporal"]
    st.markdown(f"### {cid} &nbsp; {risk_badge(camp['risk_level'])} &nbsp; {status_badge(camp['investigation_status'])}", unsafe_allow_html=True)
    k = st.columns(5)
    with k[0]: kpi_card("Risk score", f"{camp['risk_score']:.1f}", camp["risk_level"], RISK_COLORS[camp["risk_level"]])
    with k[1]: kpi_card("Events", f"{camp['event_count']:,}", f"{ev['anomalies']['count']} ML anomalies")
    with k[2]: kpi_card("Entities", f"{camp['entity_count']}", f"{len(ev['shared_entities'])} shared external", COLORS["blue"])
    with k[3]: kpi_card("Temporal span", f"{t.get('span_hours', 0)} h", f"{100 * t.get('densest_1h_window', {}).get('share', 0):.0f}% in busiest hour", COLORS["violet"])
    with k[4]: kpi_card("Confidence", camp["confidence_level"], f"{ev['rule_alerts']['total']} rule alerts", COLORS["suspicious"])

    stored = __import__("json").loads(camp["evidence_json"] or "{}")
    panel_title("Why was this cluster detected?")
    reasons = [f"Graph: a Louvain community of {stored.get('node_count', '?')} entities / {stored.get('edge_count', '?')} links with suspicious entities (graph score {camp['graph_evidence_score']:.0f}/100)."]
    if ev["rule_alerts"]["total"]:
        reasons.append(f"Rules: {ev['rule_alerts']['total']} alerts ({', '.join(f'{k} ×{v}' for k, v in list(ev['rule_alerts']['by_rule'].items())[:3])}).")
    reasons.append(f"Anomaly: {ev['anomalies']['count']} events ({ev['anomalies']['share_pct']}%) flagged by Isolation Forest (score {camp['anomaly_evidence_score']:.0f}/100).")
    reasons.append(f"Temporal: median gap {t.get('median_gap_minutes')} min; temporal score {camp['temporal_evidence_score']:.0f}/100.")
    if stored.get("shared_infrastructure"):
        reasons.append("Shared infrastructure: " + ", ".join(f"`{x}`" for x in stored["shared_infrastructure"][:6]))
    st.markdown("\n".join(f"- {r}" for r in reasons))
    n_ben = sum(b_["supports_benign"] for b_ in ev["benign_checks"])
    note(f"Quick triage: {n_ben} of {len(ev['benign_checks'])} benign explanations are supported by the telemetry. Top hypothesis confidence: {ev['hypotheses'][0]['confidence']}. Open 'Evidence & Explainability' for details.", "ok" if n_ben <= 2 else "warn")

    tabs = st.tabs(["Timeline", "Entities", "Shared infrastructure", "Graph subnetwork", "Events", "Disposition"])
    with tabs[0]:
        fig = px.scatter(cev, x="timestamp", y="event_type", color="severity", size=cev["anomaly_score"].fillna(0) + 4, size_max=14,
                         color_discrete_map={"critical": "#ef4444", "high": "#f97316", "medium": "#f59e0b", "low": "#22c55e"}, hover_data=["user_id", "destination_ip", "domain"])
        fig.update_layout(xaxis_title=None, yaxis_title=None)
        st.plotly_chart(style_fig(fig, 320), width="stretch")
        h = cev.set_index("timestamp").resample("30min").size().reset_index(name="events")
        st.plotly_chart(style_fig(px.bar(h, x="timestamp", y="events").update_traces(marker_color=COLORS["cyan"]), 160, False), width="stretch")
    with tabs[1]:
        ents = pd.DataFrame(ev["entities"])
        for typ in ["IP", "Domain", "URL", "User", "Email", "Hostname"]:
            sub = ents[ents["entity_type"] == typ] if not ents.empty else ents
            if sub.empty:
                continue
            with st.expander(f"{typ} ({len(sub)})", expanded=typ in ("IP", "Domain")):
                st.dataframe(sub[["value", "campaign_events", "global_events", "org_user_share_pct", "rarity", "rule_alerted"]].rename(columns={"campaign_events": "events here", "global_events": "events overall", "org_user_share_pct": "% of users"}), width="stretch", hide_index=True)
    with tabs[2]:
        sh = pd.DataFrame(ev["shared_entities"])
        if sh.empty:
            note("No external entity is contacted by two or more users inside this cluster.", "warn")
        else:
            st.dataframe(sh[["entity_id", "distinct_users_in_campaign", "campaign_events", "global_events", "org_user_share_pct", "rarity", "is_common_infrastructure"]].rename(columns={
                "distinct_users_in_campaign": "users here", "campaign_events": "events here", "global_events": "events overall", "org_user_share_pct": "% of all users", "is_common_infrastructure": "common?"}),
                width="stretch", hide_index=True)
            st.caption("'Common' = contacted by at least half of all users (behaves like a popular service). Rare, narrow infrastructure is the stronger signal.")
    with tabs[3]:
        g = b["graph"]
        ids = [e for e in _campaign_entities(da.db_version()).get(cid, []) if e in g]
        sub = g.subgraph(sorted(ids, key=lambda n: -g.nodes[n].get("risk_score", 0))[:150]).copy()
        alerted = {a["entity_id"] for a in b["alerts"] if a.get("entity_id")}
        if sub.number_of_nodes():
            threat_graph(to_cytoscape(sub, {n: [cid] for n in sub}, alerted), key=f"tg_{cid}", height=560)
        else:
            st.caption("No graph entity for this campaign.")
    with tabs[4]:
        st.dataframe(cev.sort_values("timestamp")[["timestamp", "event_type", "severity", "user_id", "source_ip", "destination_ip", "domain", "anomaly_score", "alert_count"]], width="stretch", hide_index=True, height=380)
    with tabs[5]:
        cur = camp["investigation_status"]
        st.markdown(f"Current status: {status_badge(cur)}", unsafe_allow_html=True)
        new = st.selectbox("Analyst disposition", ANALYST_STATUSES, index=ANALYST_STATUSES.index(cur) if cur in ANALYST_STATUSES else 0)
        st.caption("Only an analyst can mark a cluster 'Confirmed Malicious'. The system never does.")
        if st.button("Save disposition", type="primary"):
            with get_session() as s:
                update_campaign_status(s, cid, new)
            da.clear_caches()
            st.rerun()
    c1, c2 = st.columns(2)
    if c1.button("Examine evidence", icon=":material/fact_check:"):
        nav.go("evidence", selected_campaign=cid)
    if c2.button("Ask the AI investigator", icon=":material/smart_toy:"):
        nav.go("assistant", selected_campaign=cid)
