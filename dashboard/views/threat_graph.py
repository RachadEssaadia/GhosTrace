"""Page 3: Interactive Threat Intelligence Graph (Cytoscape.js on the real NetworkX graph)."""

from __future__ import annotations

from typing import Dict, List

import pandas as pd
import streamlit as st

from dashboard import data_access as da
from dashboard import nav
from dashboard.components.graph_component import threat_graph
from dashboard.components.ui import badge, esc, kpi_card, note, page_header, panel_title, risk_badge
from src.graph_engine.graph_view import (
    NODE_COLORS, entities_for_event, entity_detail, event_nodes_for, events_for_entity, select_subgraph, to_cytoscape,
)


@st.cache_data(show_spinner=False)
def _campaign_entities(version: str) -> Dict[str, List[str]]:
    """Entity ids touched by each campaign (from its events). Used for overlay + membership."""
    b = da.bundle()
    out: Dict[str, List[str]] = {}
    ev = b["events"]
    for c in b["campaigns"]:
        ids = set()
        for _, r in ev[ev["event_id"].isin(set(c["event_ids"]))].iterrows():
            ids.update(entities_for_event(r.to_dict()))
        out[c["campaign_id"]] = sorted(ids)
    return out


def _focus(eid: str) -> None:
    st.session_state["graph_focus"] = eid
    st.session_state["graph_find"] = eid


def render() -> None:
    b = da.bundle()
    g = b["graph"]
    page_header("Threat Intelligence Graph", "The real NetworkX knowledge graph. Click a node to inspect it; double-click to isolate its neighbourhood.",
                [f"{g.number_of_nodes():,} entities", f"{g.number_of_edges():,} relationships"])
    if g.number_of_nodes() == 0:
        note("No graph yet. Run the pipeline from Data & Pipeline.", "warn")
        return

    ver = da.db_version()
    membership_src = _campaign_entities(ver)
    membership: Dict[str, List[str]] = {}
    for cid, ids in membership_src.items():
        for e in ids:
            membership.setdefault(e, []).append(cid)
    alerted = {a["entity_id"] for a in b["alerts"] if a.get("entity_id")}

    types_all = sorted({d.get("type", "?") for _, d in g.nodes(data=True)})
    c1, c2, c3, c4 = st.columns([1.7, 1, 1, 1.5])
    types = c1.multiselect("Entity types", types_all, default=[t for t in types_all if t != "File"], key="g_types")
    min_risk = c2.slider("Min risk", 0, 100, 30, key="g_risk")
    max_nodes = c3.slider("Max nodes", 30, 300, 110, 10, key="g_max")
    camp_ids = ["None"] + [c["campaign_id"] for c in b["campaigns"]]
    overlay = c4.selectbox("Overlay campaign", camp_ids, index=camp_ids.index(st.session_state.get("selected_campaign")) if st.session_state.get("selected_campaign") in camp_ids and st.session_state.get("g_overlay_on") else 0, key="g_overlay")

    ranked = sorted(g.nodes, key=lambda n: -g.nodes[n].get("risk_score", 0))
    find_opts = [""] + ranked
    if "graph_find" not in st.session_state:
        st.session_state["graph_find"] = st.session_state.get("graph_focus", "")
    d1, d2, d3 = st.columns([2.6, 1, 1.2])
    focus = d1.selectbox("Focus on an entity (type to search)", find_opts, key="graph_find", format_func=lambda x: "— whole graph —" if x == "" else f"{x}  (risk {g.nodes[x].get('risk_score', 0):.0f})")
    depth = d2.radio("Depth", [1, 2], horizontal=True, key="g_depth")
    show_events = d3.toggle("Attach telemetry events", value=False, help="Adds real events as square nodes around the focused entity.", key="g_events")

    must = membership_src.get(overlay, []) if overlay != "None" else []
    sub = select_subgraph(g, types, min_risk=min_risk, max_nodes=max_nodes, focus=focus or None, depth=depth, must_include=must)
    el = to_cytoscape(sub, membership, alerted)
    if focus and show_events:
        extra = event_nodes_for(b["events"], [focus], set(sub.nodes), 25)
        el["nodes"] += extra["nodes"]
        el["edges"] += extra["edges"]

    left, right = st.columns([2.7, 1.25])
    with left:
        res = threat_graph(el, key="tg_main", height=660, selected=focus or None, highlight=must)
        legend = " ".join(f'<span class="gt-chip"><span style="width:8px;height:8px;border-radius:50%;background:{col};display:inline-block"></span>{esc(t)}</span>' for t, col in NODE_COLORS.items() if t in types_all or t == "Event")
        st.markdown(legend + '<span class="gt-chip">node size = risk + degree</span><span class="gt-chip" style="border-color:#ef4444">red ring = rule alert</span>', unsafe_allow_html=True)
    sel = (res or {}).get("selected") or focus or None
    if sel and sel.startswith("Event:"):
        sel = None
    if sel and sel not in g:
        sel = None

    with right:
        panel_title("Entity inspector")
        if not sel:
            st.markdown('<div class="gt-note">Click any node to see its type, risk, relationships (with plain-language explanations), alerts, campaigns and events.</div>', unsafe_allow_html=True)
        else:
            d = entity_detail(g, sel, b["events"], b["campaigns"], b["alerts"])
            st.markdown(f"{badge(d['type'], 'info')} **{esc(d['value'])}**", unsafe_allow_html=True)
            m = st.columns(2)
            m[0].metric("Risk", f"{d['risk_score']:.0f}/100")
            m[1].metric("Degree", d["degree"])
            m = st.columns(2)
            m[0].metric("Events", d["event_count"])
            m[1].metric("Anomalous", d["anomalous_events"])
            if d["first_seen"]:
                st.caption(f"First {d['first_seen']} · last {d['last_seen']}")
            if d["campaigns"]:
                st.markdown("**Candidate campaigns**")
                for cid in d["campaigns"][:6]:
                    if st.button(f"Open {cid}", key=f"gc_{cid}"):
                        nav.go("campaigns", selected_campaign=cid)
            b1, b2 = st.columns(2)
            if b1.button("Related events", type="primary", width="stretch"):
                nav.go("events", ev_entity=sel)
            b2.button("Expand", on_click=_focus, args=(sel,), width="stretch", help="Re-centre the graph on this entity")
            if d["alerts"]:
                with st.expander(f"Alerts ({len(d['alerts'])})"):
                    for a in d["alerts"][:8]:
                        st.markdown(f"{risk_badge(a['severity'].title())} {esc(a['title'])}", unsafe_allow_html=True)

    if sel:
        d = entity_detail(g, sel, b["events"], b["campaigns"], b["alerts"])
        t1, t2 = st.tabs(["Relationships & explanations", "Related events"])
        with t1:
            nb = pd.DataFrame(d["neighbours"][:40])
            if nb.empty:
                st.caption("No neighbours.")
            else:
                st.dataframe(nb[["entity", "type", "relationship", "evidence_count", "risk", "explanation"]], width="stretch", hide_index=True, height=300,
                             column_config={"risk": st.column_config.ProgressColumn("risk", min_value=0, max_value=100, format="%.0f")})
        with t2:
            rel = events_for_entity(b["events"], sel).sort_values("timestamp", ascending=False).head(60)
            st.dataframe(rel[["timestamp", "event_type", "severity", "user_id", "destination_ip", "domain", "anomaly_score", "campaigns"]], width="stretch", hide_index=True, height=300)
