"""Page 1: Command Center / Executive dashboard. Every number comes from the database."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard import data_access as da
from dashboard import nav
from dashboard.components.ui import kpi_card, note, page_header, panel_title, style_fig
from dashboard.styles.theme import COLORS, RISK_COLORS, SEVERITY_COLORS
from src.campaign_engine.correlator import classify_risk_level
from src.data_generator.generator import SyntheticDatasetGenerator
from src.evaluation.evaluator import evaluate_detection_approaches
from src.pipeline import run_full_pipeline


def _onboarding() -> None:
    st.markdown(
        '<div class="gt-empty"><div style="font-size:2.2rem">🛰️</div><h3>No dataset analysed yet</h3>'
        "<p>GhostTrace hides simulated attack campaigns inside normal enterprise traffic, then tries to rediscover them.</p></div>",
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns([1, 1, 1])
    with c1:
        if st.button("⚡ Load demo & run detection", type="primary", width="stretch"):
            bar = st.progress(0.0, text="Generating 10,000 events (seed 42)...")
            df = SyntheticDatasetGenerator(seed=42).generate(num_events=10000, num_campaigns=2)
            run_full_pipeline(df, dataset_name="ghosttrace_demo", source_type="generated", progress_callback=lambda s, f: bar.progress(min(1.0, f), text=s))
            da.clear_caches()
            st.rerun()
    with c2:
        if st.button("Build my own scenario", width="stretch"):
            nav.go("pipeline")
    with c3:
        if st.button("See model results", width="stretch"):
            nav.go("lab")


def render() -> None:
    b = da.bundle()
    ev, campaigns, alerts, entities = b["events"], b["campaigns"], b["alerts"], b["entities"]
    ds = b["dataset"] or {}
    page_header("Command Center", "Live view of everything the detection pipeline has found in the active dataset.",
                [f"Dataset: {ds.get('name', '-')}"] if ds else [])
    if ev.empty:
        _onboarding()
        return

    # ---------------- workflow strip
    top = campaigns[0] if campaigns else None
    w = st.columns([1, 1, 1, 1, 1])
    for col, (t, v, s) in zip(w, [
        ("1 · Data", f"{len(ev):,}", "events ingested"),
        ("2 · Detection", f"{len(alerts) + int(ev['is_anomaly'].sum()):,}", "alerts + anomalies"),
        ("3 · Graph", f"{b['graph'].number_of_nodes():,}", f"entities · {b['graph'].number_of_edges():,} links"),
        ("4 · Campaigns", f"{len(campaigns)}", "candidates to triage"),
        ("5 · Report", f"{len(b['investigations'])}", "investigations saved"),
    ]):
        with col:
            kpi_card(t, v, s, COLORS["blue"])

    # ---------------- filters
    st.write("")
    f1, f2, f3, f4 = st.columns([1.3, 1.3, 1.1, 1.1])
    dmin, dmax = ev["timestamp"].min().date(), ev["timestamp"].max().date()
    rng = f1.date_input("Date range", (dmin, dmax), min_value=dmin, max_value=dmax)
    types = f2.multiselect("Event types", sorted(ev["event_type"].unique()), placeholder="All types")
    sevs = f3.multiselect("Event severity", ["critical", "high", "medium", "low"], placeholder="All severities")
    levels = f4.multiselect("Campaign risk level", ["Critical", "High", "Medium", "Low"], placeholder="All levels")

    f = ev
    if isinstance(rng, (tuple, list)) and len(rng) == 2:
        f = f[(f["timestamp"].dt.date >= rng[0]) & (f["timestamp"].dt.date <= rng[1])]
    if types:
        f = f[f["event_type"].isin(types)]
    if sevs:
        f = f[f["severity"].isin(sevs)]
    camps = [c for c in campaigns if (not levels or c["risk_level"] in levels)]
    ids = set(f["event_id"])
    f_alerts = [a for a in alerts if a["event_id"] in ids]

    suspicious = f[(f["is_anomaly"]) | (f["alert_count"] > 0) | (f["campaigns"] != "")]
    crit = sum(1 for a in f_alerts if a["severity"].lower() == "critical")
    high_risk = sum(1 for e in entities if (e["risk_score"] or 0) >= 50)
    peak = max((c["risk_score"] for c in camps), default=0.0)
    lvl = classify_risk_level(peak) if camps else "Low"
    lvl_color = {"Critical": COLORS["critical"], "High": "#f97316", "Medium": COLORS["suspicious"], "Low": COLORS["normal"]}[lvl]

    k = st.columns(7)
    with k[0]: kpi_card("Events analysed", f"{len(f):,}", f"of {len(ev):,} total")
    with k[1]: kpi_card("Suspicious events", f"{len(suspicious):,}", f"{100 * len(suspicious) / max(1, len(f)):.0f}% flagged by any detector", COLORS["suspicious"])
    with k[2]: kpi_card("ML anomalies", f"{int(f['is_anomaly'].sum()):,}", "Isolation Forest", COLORS["blue"])
    with k[3]: kpi_card("Security alerts", f"{len(f_alerts):,}", f"{crit} critical · rule engine", COLORS["critical"] if crit else COLORS["suspicious"])
    with k[4]: kpi_card("Candidate campaigns", f"{len(camps)}", "unconfirmed clusters", COLORS["cyan"])
    with k[5]: kpi_card("High-risk entities", f"{high_risk:,}", "risk score ≥ 50", COLORS["violet"])
    with k[6]: kpi_card("Threat level", lvl.upper(), f"peak campaign risk {peak:.1f}/100", lvl_color)

    # ---------------- row 1
    a, c = st.columns([3, 2])
    with a:
        panel_title("Threat activity timeline (hourly)")
        h = f.set_index("timestamp")
        tl = pd.DataFrame({
            "All events": h.resample("1h").size(),
            "ML anomalies": h[h["is_anomaly"]].resample("1h").size(),
            "Rule-alerted": h[h["alert_count"] > 0].resample("1h").size(),
        }).fillna(0).reset_index()
        fig = go.Figure()
        fig.add_trace(go.Scatter(x=tl["timestamp"], y=tl["All events"], name="All events", fill="tozeroy", line=dict(color=COLORS["cyan"], width=1.5), fillcolor="rgba(34,211,238,.10)"))
        fig.add_trace(go.Scatter(x=tl["timestamp"], y=tl["ML anomalies"], name="ML anomalies", line=dict(color=COLORS["suspicious"], width=1.6)))
        fig.add_trace(go.Scatter(x=tl["timestamp"], y=tl["Rule-alerted"], name="Rule-alerted", line=dict(color=COLORS["critical"], width=1.6)))
        st.plotly_chart(style_fig(fig, 280), width="stretch")
    with c:
        panel_title("Events by type")
        d = f.assign(kind=f["is_anomaly"].map({True: "Anomalous", False: "Normal"})).groupby(["event_type", "kind"]).size().reset_index(name="n")
        fig = px.bar(d, y="event_type", x="n", color="kind", orientation="h", color_discrete_map={"Normal": "#1e3a5f", "Anomalous": COLORS["suspicious"]})
        fig.update_layout(yaxis_title=None, xaxis_title=None)
        st.plotly_chart(style_fig(fig, 280), width="stretch")

    # ---------------- row 2
    a, c, d_ = st.columns([2, 3, 2])
    with a:
        panel_title("Campaign risk distribution")
        if camps:
            dist = pd.Series([x["risk_level"] for x in camps]).value_counts().reset_index()
            dist.columns = ["level", "n"]
            fig = px.pie(dist, names="level", values="n", hole=.62, color="level", color_discrete_map=RISK_COLORS)
            fig.update_traces(textinfo="value", textfont_size=13)
            st.plotly_chart(style_fig(fig, 250), width="stretch")
        else:
            st.caption("No campaign matches the filters.")
    with c:
        panel_title("Campaign activity windows")
        if camps:
            tdf = pd.DataFrame([{"campaign": x["campaign_id"], "start": x["first_seen"], "end": x["last_seen"], "level": x["risk_level"], "events": x["event_count"], "risk": x["risk_score"]} for x in camps[:12]])
            fig = px.timeline(tdf, x_start="start", x_end="end", y="campaign", color="level", color_discrete_map=RISK_COLORS, hover_data=["events", "risk"])
            fig.update_yaxes(autorange="reversed", title=None)
            fig.update_layout(xaxis_title=None)
            st.plotly_chart(style_fig(fig, 250), width="stretch")
        else:
            st.caption("No campaign matches the filters.")
    with d_:
        panel_title("Alert severity")
        if f_alerts:
            sv = pd.Series([a_["severity"].lower() for a_ in f_alerts]).value_counts().reset_index()
            sv.columns = ["severity", "n"]
            fig = px.bar(sv, x="severity", y="n", color="severity", color_discrete_map=SEVERITY_COLORS)
            fig.update_layout(xaxis_title=None, yaxis_title=None)
            st.plotly_chart(style_fig(fig, 250, legend=False), width="stretch")

    # ---------------- row 3
    a, c = st.columns([3, 2])
    with a:
        panel_title("Top suspicious entities")
        ent = pd.DataFrame(entities)
        if not ent.empty and "risk_score" in ent.columns:
            ent = ent.sort_values("risk_score", ascending=False).head(10)
            st.dataframe(ent[["entity_id", "entity_type", "occurrence_count", "risk_score"]].rename(columns={"entity_id": "Entity", "entity_type": "Type", "occurrence_count": "Seen", "risk_score": "Risk"}),
                         column_config={"Risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%.0f")}, width="stretch", hide_index=True, height=300)
        else:
            st.caption("No entities extracted in the active dataset.")
    with c:
        eval_title = (
            "Detection indicators (vs. simulated ground truth)"
            if ds.get("source_type", "generated") == "generated"
            else "Detection indicators (ground truth)"
        )
        panel_title(eval_title)
        e = evaluate_detection_approaches(ev, campaigns)
        if e.get("evaluated"):
            a_, g_, cl = e["approach_a_isolated"], e["approach_b_graph_correlation"], e["campaign_level"]
            m = st.columns(2)
            m[0].metric("Isolation Forest precision", a_["precision"])
            m[1].metric("Isolation Forest recall", a_["recall"])
            m = st.columns(2)
            m[0].metric("Graph correlation precision", g_["precision"])
            m[1].metric("Graph correlation recall", g_["recall"])
            st.caption(f"{cl['matched_gt_campaigns']} of {cl['gt_campaigns']} simulated campaigns rediscovered among {cl['pred_campaigns']} candidates. Synthetic data: not a production accuracy claim.")
        else:
            st.caption(e.get("reason") or "No ground truth in this dataset (e.g. uploaded logs), so no accuracy can be computed.")

    panel_title("Recent security incidents")
    al = pd.DataFrame(f_alerts)
    if not al.empty:
        al = al.merge(ev[["event_id", "timestamp", "user_id"]], on="event_id", how="left")
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        al["r"] = al["severity"].str.lower().map(rank).fillna(4)
        al = al.sort_values(["timestamp"], ascending=False).sort_values("r", kind="stable").head(12)
        st.dataframe(al[["timestamp", "severity", "title", "user_id", "entity_id"]].rename(columns={"timestamp": "Time", "severity": "Severity", "title": "Alert", "user_id": "User", "entity_id": "Entity"}),
                     width="stretch", hide_index=True, height=300)
    if top:
        if st.button(f"Investigate top candidate: {top['campaign_id']} (risk {top['risk_score']:.1f})", type="primary", icon=":material/radar:"):
            nav.go("campaigns", selected_campaign=top["campaign_id"])
