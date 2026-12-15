"""Page 5: Campaign Evidence & Explainability."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard import data_access as da
from dashboard import nav
from dashboard.components.ui import badge, esc, note, page_header, panel_title, risk_badge, status_badge, style_fig
from dashboard.styles.theme import COLORS


def render() -> None:
    b = da.bundle()
    page_header("Evidence & Explainability", "Why were these events grouped? Every statement below is computed from stored telemetry and traceable to event IDs.")
    if not b["campaigns"]:
        note("No candidate campaign yet.", "warn")
        return
    camp = nav.campaign_selector(b["campaigns"], "ev_camp_sel")
    cid = camp["campaign_id"]
    ev = da.evidence_for(cid)
    st.markdown(f"{risk_badge(camp['risk_level'])} {status_badge(camp['investigation_status'])} &nbsp; {ev['classification']}", unsafe_allow_html=True)

    # ---------------- score breakdown
    a, c = st.columns([3, 2])
    sb = ev["score_breakdown"]
    with a:
        panel_title("Suspicion score breakdown")
        fig = go.Figure()
        cols = [COLORS["cyan"], COLORS["suspicious"], COLORS["violet"]]
        for comp, col in zip(sb["components"], cols):
            fig.add_trace(go.Bar(y=["risk"], x=[comp["contribution"]], name=f"{comp['label']} · {comp['score']} × {comp['weight']}", orientation="h", marker_color=col, text=f"{comp['contribution']}", textposition="inside"))
        fig.update_layout(barmode="stack", xaxis=dict(range=[0, 100], title="risk points (0-100)"), yaxis=dict(visible=False), legend=dict(orientation="h", y=-0.55, x=0, font=dict(size=10)))
        st.plotly_chart(style_fig(fig, 215), width="stretch")
        st.caption(sb["formula"] + (" · reconciles with the stored score ✓" if sb["reconciles"] else " · WARNING: does not reconcile"))
    with c:
        panel_title("Corroboration")
        m = st.columns(2)
        m[0].metric("Rule alerts", ev["rule_alerts"]["total"])
        m[1].metric("ML anomalies", f"{ev['anomalies']['count']} ({ev['anomalies']['share_pct']}%)")
        n_ben = sum(x["supports_benign"] for x in ev["benign_checks"])
        m = st.columns(2)
        m[0].metric("Benign checks supported", f"{n_ben}/{len(ev['benign_checks'])}")
        m[1].metric("Top hypothesis", ev["hypotheses"][0]["confidence"])

    t1, t2, t3, t4, t5 = st.tabs(["Shared entities & rarity", "Relationship strength", "Temporal proximity", "Benign explanations", "Facts vs hypotheses"])
    with t1:
        sh = pd.DataFrame(ev["shared_entities"])
        if sh.empty:
            note("No shared external entity: the link between these events rests only on graph proximity.", "warn")
        else:
            fig = px.scatter(sh, x="org_user_share_pct", y="rarity", size="campaign_events", color="is_common_infrastructure", hover_name="entity_id",
                             color_discrete_map={True: "#64748b", False: "#ef4444"}, labels={"org_user_share_pct": "% of all users who contact it", "rarity": "rarity (1 = unique)", "is_common_infrastructure": "common"})
            fig.add_vline(x=50, line_dash="dot", line_color="#475569", annotation_text="≥50% of users: popular service", annotation_font_color="#8aa0bf")
            st.plotly_chart(style_fig(fig, 320), width="stretch")
            st.dataframe(sh[["entity_id", "distinct_users_in_campaign", "campaign_events", "global_events", "global_share_pct", "org_user_share_pct", "rarity", "rule_alerted"]], width="stretch", hide_index=True)
    with t2:
        rel = pd.DataFrame(ev["relationships"])
        if rel.empty:
            st.caption("No graph relationship around the key entities.")
        else:
            rel["link"] = rel["source"] + " — " + rel["relationship_type"] + " — " + rel["target"]
            st.plotly_chart(style_fig(px.bar(rel.head(15).iloc[::-1], x="strength", y="link", orientation="h", color="relationship_type").update_layout(yaxis_title=None), 380), width="stretch")
            st.caption("Strength = relationship-type weight × evidence volume. A strong link between two popular entities is still weak evidence of malice.")
    with t3:
        t = ev["temporal"]
        m = st.columns(4)
        m[0].metric("Span", f"{t.get('span_hours')} h")
        m[1].metric("Median gap", f"{t.get('median_gap_minutes')} min")
        m[2].metric("Busiest 1 h", f"{100 * t['densest_1h_window']['share']:.0f}%")
        m[3].metric("Off-hours share", f"{t.get('off_hours_share_pct')}%")
        cev = da.campaign_events(b, camp)
        h = cev.set_index("timestamp").resample("15min").size().reset_index(name="events")
        st.plotly_chart(style_fig(px.area(h, x="timestamp", y="events").update_traces(line_color=COLORS["cyan"]), 240, False), width="stretch")
        if t.get("overlapping_global_bursts"):
            st.caption(f"{len(t['overlapping_global_bursts'])} dataset-wide burst window(s) overlap this activity.")
    with t4:
        note("Each alternative explanation is TESTED against this cluster's data. 'Supported' means the data is consistent with a harmless cause.", "info")
        for chk in ev["benign_checks"]:
            col = "#f59e0b" if chk["supports_benign"] else "#334155"
            tag = "SUPPORTED BY DATA" if chk["supports_benign"] else "not supported"
            st.markdown(f'<div class="gt-card" style="border-left:3px solid {col};margin:.35rem 0"><b>{esc(chk["explanation"])}</b> &nbsp;<span class="gt-chip">{tag}</span><br><span style="color:#8aa0bf;font-size:.84rem">{esc(chk["observation"])}</span></div>', unsafe_allow_html=True)
    with t5:
        l, r = st.columns(2)
        with l:
            panel_title("Confirmed facts (observable)")
            for fct in ev["confirmed_facts"]:
                st.markdown(f"- {fct['statement']}")
        with r:
            panel_title("Hypotheses (need verification)")
            for h_ in ev["hypotheses"]:
                st.markdown(f"**{h_['confidence']}** · {h_['hypothesis']}  \n*Signals:* {'; '.join(h_['supporting_signals'])}  \n*To verify:* {h_['to_verify']}")
        ids = sorted({i for f_ in ev["confirmed_facts"] for i in f_["evidence"] if i.startswith("EVT-")})
        if ids:
            pick = st.selectbox("Trace an evidence ID back to raw telemetry", ids)
            st.dataframe(b["events"][b["events"]["event_id"] == pick].drop(columns=["ground_truth_label", "ground_truth_campaign"], errors="ignore"), width="stretch", hide_index=True)
    if ev.get("evaluation_only"):
        with st.expander("Evaluation-only: synthetic ground truth (never used by detectors)"):
            eo = ev["evaluation_only"]
            st.write(f"{eo['label_purity_pct']}% of this cluster's events are truly malicious in the simulation; matches: {', '.join(eo['matches_ground_truth_campaign']) or 'none'}.")
            st.json(eo["label_counts"])
