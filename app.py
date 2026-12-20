"""GhostTrace - AI-powered Cyber Threat Intelligence & Hidden Campaign Discovery.

Thin router. All logic lives in ``src/`` (algorithms) and ``dashboard/views`` (pages).
Run with:  streamlit run app.py
"""

import html
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import streamlit as st

from dashboard import data_access as da
from dashboard import nav
from dashboard.styles.theme import SOC_CSS
from dashboard.views import (
    assistant, campaigns, command_center, evidence, event_explorer, live_monitor, model_lab, pipeline_mgmt, reports, threat_graph,
)
from database.db import init_db

st.set_page_config(page_title="GhostTrace | Cyber Threat Intelligence", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
st.markdown(SOC_CSS, unsafe_allow_html=True)
init_db()

PAGES = {
    "command": st.Page(command_center.render, title="Command Center", icon=":material/dashboard:", url_path="command-center", default=True),
    "pipeline": st.Page(pipeline_mgmt.render, title="Data & Pipeline", icon=":material/account_tree:", url_path="data-pipeline"),
    "live": st.Page(live_monitor.render, title="Network Monitoring", icon=":material/wifi_tethering:", url_path="network-monitoring"),
    "events": st.Page(event_explorer.render, title="Event Explorer", icon=":material/manage_search:", url_path="events"),
    "graph": st.Page(threat_graph.render, title="Threat Graph", icon=":material/hub:", url_path="threat-graph"),
    "campaigns": st.Page(campaigns.render, title="Campaign Discovery", icon=":material/radar:", url_path="campaigns"),
    "evidence": st.Page(evidence.render, title="Evidence & Explainability", icon=":material/fact_check:", url_path="evidence"),
    "assistant": st.Page(assistant.render, title="AI Investigator", icon=":material/smart_toy:", url_path="ai-investigator"),
    "lab": st.Page(model_lab.render, title="Model Laboratory", icon=":material/science:", url_path="model-lab"),
    "reports": st.Page(reports.render, title="Reports & Export", icon=":material/download:", url_path="reports"),
}
nav.register(PAGES)

st.logo(str(Path(__file__).resolve().parent / "dashboard" / "static" / "logo.svg"), size="large")

page = st.navigation(
    {"Workflow": [PAGES["command"], PAGES["pipeline"], PAGES["live"]],
     "Investigate": [PAGES["events"], PAGES["graph"], PAGES["campaigns"], PAGES["evidence"]],
     "Intelligence": [PAGES["assistant"], PAGES["lab"], PAGES["reports"]]},
    position="sidebar",
)

b = da.bundle()
ds = b["dataset"]
with st.sidebar:
    if ds and not b["events"].empty:
        source_type = str(ds.get("source_type") or "generated")
        if source_type == "live_offline":
            badge_label, badge_color = "Offline capture (Live)", "#22d3ee"
        elif source_type == "uploaded":
            badge_label, badge_color = "Uploaded logs", "#a78bfa"
        else:
            badge_label, badge_color = "Synthetic data", "#fbbf24"
        safe_name = html.escape(str(ds["name"]))
        st.markdown(f'<div class="gt-side-card"><span class="gt-dot"></span><b>{safe_name}</b><br>{len(b["events"]):,} events · {len(b["campaigns"])} candidate campaigns<br>'
                    f'<span style="color:{badge_color}">{badge_label}</span> · last run {ds["created_at"]:%b %d %H:%M} UTC</div>', unsafe_allow_html=True)
    else:
        st.markdown('<div class="gt-side-card"><span class="gt-dot off"></span><b>No dataset loaded</b><br>Open Data &amp; Pipeline or the Command Center to start.</div>', unsafe_allow_html=True)

page.run()
