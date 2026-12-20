"""Page 9: Reports & Export Center. Every export is built from the live database."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from config.settings import settings
from dashboard import data_access as da
from dashboard import nav
from dashboard.components.ui import note, page_header, panel_title
from database.db import get_session
from database.repositories import save_investigation
from src.ai_agent.investigator import InvestigationAgent
from src.live.service import export_session_report_markdown, load_latest_session
from src.reporting.exporter import dataframe_to_csv_bytes, evidence_tables, report_pdf_bytes

GT = ["ground_truth_label", "ground_truth_campaign"]


def _pdf_footer(b: dict) -> str:
    source_type = str((b.get("dataset") or {}).get("source_type") or "generated")
    if source_type == "live_offline":
        return "GhostTrace - offline laboratory capture - candidate findings require analyst verification"
    if source_type == "uploaded":
        return "GhostTrace - uploaded logs - candidate findings require analyst verification"
    return "GhostTrace - synthetic data - candidate findings require analyst verification"


def render() -> None:
    b = da.bundle()
    page_header("Reports & Export Center", "Generate investigation reports and export real results (CSV, JSON, PDF).")
    if b["events"].empty:
        note("Nothing to export yet. Run the pipeline first.", "warn")
        return
    footer = _pdf_footer(b)
    live_session = load_latest_session()
    ds_name = (b.get("dataset") or {}).get("name")
    show_live = bool(live_session and ds_name and live_session.get("dataset_name") == ds_name)
    tab_names = ["Investigation report", "Campaigns", "Evidence", "Events & alerts", "Previous investigations", "Evaluation files"]
    if show_live:
        tab_names.append("Live session")
    tabs = st.tabs(tab_names)

    with tabs[0]:
        if not b["campaigns"]:
            st.caption("No campaign.")
        else:
            camp = nav.campaign_selector(b["campaigns"], "rp_camp")
            ev = da.evidence_for(camp["campaign_id"])
            if st.button("Generate report", type="primary", icon=":material/description:"):
                agent = InvestigationAgent()
                inv = agent.investigate_campaign(camp, da.campaign_events(b, camp), [a for a in b["alerts"] if a["event_id"] in set(camp["event_ids"])], ev)
                with get_session() as s:
                    save_investigation(s, inv)
                da.clear_caches()
                st.session_state[f"rp_{camp['campaign_id']}"] = inv
            inv = st.session_state.get(f"rp_{camp['campaign_id']}")
            if inv:
                with st.container(border=True):
                    st.markdown(inv["report_markdown"])
                a, c = st.columns(2)
                a.download_button("Download PDF", report_pdf_bytes(f"GhostTrace Investigation - {camp['campaign_id']}", inv["report_markdown"], footer=footer), file_name=f"{camp['campaign_id']}_report.pdf", mime="application/pdf", width="stretch")
                c.download_button("Download Markdown", inv["report_markdown"], file_name=f"{camp['campaign_id']}_report.md", mime="text/markdown", width="stretch")

    with tabs[1]:
        rows = [{k: v for k, v in c.items() if k not in ("event_ids", "evidence_json")} | {"event_count_ids": len(c["event_ids"])} for c in b["campaigns"]]
        df = pd.DataFrame(rows)
        st.dataframe(df, width="stretch", hide_index=True)
        a, c = st.columns(2)
        a.download_button("Campaigns CSV", dataframe_to_csv_bytes(df), file_name="campaigns.csv", mime="text/csv", width="stretch")
        c.download_button("Campaigns JSON (with evidence)", json.dumps(b["campaigns"], indent=2, default=str), file_name="campaigns.json", mime="application/json", width="stretch")

    with tabs[2]:
        if b["campaigns"]:
            camp = nav.campaign_selector(b["campaigns"], "rp_ev_camp", "Campaign for evidence export")
            ev = da.evidence_for(camp["campaign_id"])
            tables = evidence_tables(ev)
            name = st.selectbox("Evidence table", list(tables))
            st.dataframe(tables[name], width="stretch", hide_index=True)
            a, c = st.columns(2)
            a.download_button(f"{name}.csv", dataframe_to_csv_bytes(tables[name]), file_name=f"{camp['campaign_id']}_{name}.csv", mime="text/csv", width="stretch")
            c.download_button("Full evidence JSON", json.dumps(ev, indent=2, default=str), file_name=f"{camp['campaign_id']}_evidence.json", mime="application/json", width="stretch")

    with tabs[3]:
        ev_df = b["events"].drop(columns=GT, errors="ignore")
        n = st.slider("Rows to export", 100, min(50000, len(ev_df)), min(10000, len(ev_df)), 100)
        only = st.toggle("Only suspicious (anomaly, alert or campaign)", value=False)
        src = ev_df[(ev_df["is_anomaly"]) | (ev_df["alert_count"] > 0) | (ev_df["campaigns"] != "")] if only else ev_df
        st.caption(f"{len(src):,} matching events; exporting {min(n, len(src)):,}.")
        a, c = st.columns(2)
        a.download_button("Events CSV", dataframe_to_csv_bytes(src.head(n)), file_name="events.csv", mime="text/csv", width="stretch")
        c.download_button("Alerts CSV", dataframe_to_csv_bytes(pd.DataFrame(b["alerts"])), file_name="alerts.csv", mime="text/csv", width="stretch")
        st.caption("Cell values starting with = + - @ are neutralised so spreadsheets cannot execute them. Synthetic labels are never exported with events.")

    with tabs[4]:
        invs = b["investigations"]
        if not invs:
            st.caption("No saved investigation yet. Generate one in the AI Assistant or the first tab.")
        else:
            st.dataframe(pd.DataFrame([{k: v for k, v in i.items() if k != "report_markdown"} for i in invs]), width="stretch", hide_index=True)
            pick = st.selectbox("Open an investigation", [i["investigation_id"] for i in invs])
            sel = next(i for i in invs if i["investigation_id"] == pick)
            with st.container(border=True):
                st.markdown(sel["report_markdown"])
            st.download_button("Download PDF", report_pdf_bytes(f"GhostTrace Investigation - {sel['campaign_id']}", sel["report_markdown"], footer=footer), file_name=f"{pick}.pdf", mime="application/pdf")

    with tabs[5]:
        files = sorted(settings.results_dir.glob("*"))
        for f in files:
            if f.suffix in (".csv", ".json", ".jsonl"):
                st.download_button(f.name, f.read_bytes(), file_name=f.name, key=f"dl_{f.name}")
        if not files:
            st.caption("No evaluation file in data/results yet.")

    if show_live and live_session is not None:
        with tabs[6]:
            md = export_session_report_markdown(live_session)
            with st.container(border=True):
                st.markdown(md)
            sid = live_session.get("session_id") or "live_session"
            a, c, d_ = st.columns(3)
            a.download_button("Live report PDF", report_pdf_bytes(f"GhostTrace Live Report - {sid}", md, footer=footer), file_name=f"{sid}.pdf", mime="application/pdf", width="stretch")
            c.download_button("Live report Markdown", md, file_name=f"{sid}.md", mime="text/markdown", width="stretch")
            d_.download_button("Live session JSON", json.dumps(live_session, indent=2, default=str), file_name=f"{sid}.json", mime="application/json", width="stretch")
