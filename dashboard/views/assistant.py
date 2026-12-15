"""Page 6: AI Investigation Assistant (deterministic evidence engine, optional verified LLM rewrite)."""

from __future__ import annotations

import streamlit as st

from dashboard import data_access as da
from dashboard import nav
from dashboard.components.ui import esc, note, page_header, panel_title, risk_badge, status_badge
from database.db import get_session
from database.repositories import save_investigation
from src.ai_agent.investigator import SUPPORTED_QUESTIONS, InvestigationAgent
from src.reporting.exporter import report_pdf_bytes


def render() -> None:
    b = da.bundle()
    agent = InvestigationAgent()
    page_header("AI Investigation Assistant", "Ask questions about a campaign. Answers are built only from its stored evidence.")
    if not b["campaigns"]:
        note("No candidate campaign yet.", "warn")
        return
    note(f"Engine: {agent.mode_label}. It does not use a large language model unless you configure an API key, and even then it may not add any indicator absent from the evidence.", "info")
    camp = nav.campaign_selector(b["campaigns"], "as_camp_sel")
    cid = camp["campaign_id"]
    ev = da.evidence_for(cid)
    cev = da.campaign_events(b, camp)
    rel_alerts = [a for a in b["alerts"] if a["event_id"] in set(camp["event_ids"])]
    st.markdown(f"{risk_badge(camp['risk_level'])} {status_badge(camp['investigation_status'])}", unsafe_allow_html=True)

    hist_key = f"chat_{cid}"
    st.session_state.setdefault(hist_key, [])
    panel_title("Quick questions")
    pick = st.pills("Questions", SUPPORTED_QUESTIONS, label_visibility="collapsed", key=f"pill_{cid}")
    typed = st.chat_input("Ask about this campaign (why correlated, key entities, benign explanations, next steps...)")
    question = typed or pick
    last = st.session_state.get(f"lastq_{cid}")
    if question and (typed or question != last):
        st.session_state[f"lastq_{cid}"] = question
        st.session_state[hist_key].append((question, agent.answer_question(question, camp, cev, rel_alerts, ev)))
    for q, a in st.session_state[hist_key][-6:]:
        with st.chat_message("user"):
            st.write(q)
        with st.chat_message("assistant", avatar=":material/shield:"):
            st.markdown(a)
    if not st.session_state[hist_key]:
        st.markdown(agent.answer_question("summarize", camp, cev, rel_alerts, ev))

    st.divider()
    panel_title("Full investigation report")
    if st.button("Generate & save investigation report", type="primary", icon=":material/description:"):
        inv = agent.investigate_campaign(camp, cev, rel_alerts, ev)
        with get_session() as s:
            save_investigation(s, inv)
        da.clear_caches()
        st.session_state[f"report_{cid}"] = inv
    inv = st.session_state.get(f"report_{cid}")
    if inv:
        st.caption(f"{inv['investigation_id']} · mode: {inv['mode']}")
        with st.container(border=True):
            st.markdown(inv["report_markdown"])
        d1, d2 = st.columns(2)
        d1.download_button("Download Markdown", inv["report_markdown"], file_name=f"{cid}_report.md", mime="text/markdown", width="stretch")
        d2.download_button("Download PDF", report_pdf_bytes(f"GhostTrace Investigation - {cid}", inv["report_markdown"]), file_name=f"{cid}_report.pdf", mime="application/pdf", width="stretch")
    with st.expander("Evidence the assistant is allowed to use (audit trail)"):
        st.json({k: ev[k] for k in ("score_breakdown", "shared_entities", "benign_checks", "confirmed_facts", "hypotheses")})
