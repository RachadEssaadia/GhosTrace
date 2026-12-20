"""Network Monitoring: GhostTrace Live status, offline captures, and SOC pipeline integration."""

from __future__ import annotations

import json

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard import data_access as da
from dashboard import nav
from dashboard.components.ui import empty_state, key_values, kpi_card, note, page_header, panel_title, style_fig
from dashboard.styles.theme import COLORS, SEVERITY_COLORS
from database.backup import database_has_data
from src.live.errors import LiveCaptureDenied, LiveIntegrationError
from src.live.normalize import ALERT_SEVERITY
from src.live.service import (
    OFFLINE_SCENARIOS,
    export_session_report_markdown,
    ingest_offline,
    monitoring_status,
    request_interface_capture,
)
from src.reporting.exporter import dataframe_to_csv_bytes, report_pdf_bytes


def _session_matches_dataset(session: dict, dataset_name: str) -> bool:
    return bool(session) and session.get("dataset_name") == dataset_name


def render() -> None:
    status = monitoring_status()
    session = st.session_state.get("live_session") or status.get("session") or {}
    summary = (session or {}).get("summary") or {}
    capture = status["capture"]
    engine_ver = status.get("engine_version") or "unknown"
    engine_src = status.get("engine_source") or "unavailable"
    capture_label = capture["mode"].upper()
    capture_color = COLORS["suspicious"] if capture["mode"] == "disabled" else COLORS["cyan"]

    page_header(
        "Network Monitoring",
        "Packet-window detection from GhostTrace Live, normalized into GhostTrace events, alerts, evidence, and reports.",
        [f"Engine v{engine_ver} ({engine_src})" if status["engine_available"] else "Engine missing", "Offline captures", f"Interface capture: {capture['mode']}"],
        synthetic=False,
    )

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        kpi_card(
            "Engine",
            "READY" if status["engine_available"] else "MISSING",
            f"GhostTrace Live v{engine_ver}" if status["engine_available"] else "modules not found",
            COLORS["normal"] if status["engine_available"] else COLORS["critical"],
        )
    with c2:
        kpi_card("Capture", capture_label, "no interface is opened", capture_color)
    with c3:
        kpi_card("Alerts", f"{summary.get('alerts', 0):,}", "Live detector", COLORS["cyan"])
    with c4:
        kpi_card("Incidents", f"{summary.get('incidents', 0):,}", "reconstructed timelines", COLORS["violet"])
    with c5:
        kpi_card("Events", f"{summary.get('ghosttrace_events', 0):,}", "normalized for GhostTrace", COLORS["blue"])

    note(
        "Interface capture stays closed in this build. This page analyses authorized offline CSV captures already on disk, "
        "does not scan networks, and does not generate traffic. "
        "Live correlation never joins separate scenarios; the GhostTrace graph may still show a shared laboratory address such as 127.0.0.1.",
        "warn",
    )
    if not status["engine_available"]:
        empty_state("Live engine unavailable", status.get("detail") or "Set GHOSTTRACE_LIVE_ROOT to the GhostTrace Live project.", "📡")
        return

    left, right = st.columns([1.3, 1])
    with left:
        panel_title("Offline demonstration")
        present = [name for name, info in status["scenarios"].items() if info.get("present")]
        chosen = st.multiselect("Laboratory captures", list(OFFLINE_SCENARIOS), default=present or None)
        has_db = database_has_data()
        snapshot = True
        confirmed = True
        if has_db:
            snapshot = st.checkbox("Save a snapshot of the current database first (recommended)", value=True)
            confirmed = st.checkbox("I understand the active dataset will be replaced", value=False)
        if st.button("Analyse captures and run detection", type="primary", disabled=not chosen or (has_db and not confirmed)):
            bar = st.progress(0.05, text="Running GhostTrace Live detectors...")
            try:
                result = ingest_offline(
                    chosen,
                    progress_callback=lambda stage, frac: bar.progress(min(1.0, max(frac, 0.1)), text=stage),
                    snapshot_before=bool(snapshot and has_db),
                )
            except LiveIntegrationError as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"Unexpected error while running Live monitoring: {type(exc).__name__}: {exc}")
            else:
                st.session_state["live_session"] = result["session"]
                da.clear_caches()
                st.rerun()
        for name, info in status["scenarios"].items():
            if info["present"]:
                label = f"{name}: {info['file']} ({info['bytes']:,} bytes)"
            else:
                label = f"{name}: {info['file']} (not bundled — optional; set LIVE_CAPTURES_DIR)"
            st.caption(label)
        if summary:
            st.caption(
                f"Last pass {summary.get('duration_seconds', 0)}s · "
                f"packets {summary.get('packets_valid', 0):,}/{summary.get('packets_seen', 0):,} valid · "
                f"evidence {summary.get('evidence_records', 0)} · leads {summary.get('investigation_leads', 0)}"
            )
    with right:
        panel_title("Interface capture policy")
        key_values({
            "Policy": capture["mode"],
            "Implementation": "not included (offline only)",
            "Traffic generation": "never",
            "Allow-list": ", ".join(capture["allowed_interfaces"]) or "empty",
        })
        interface = st.text_input("Interface name", value="", placeholder="not used in this build")
        if st.button("Start interface capture"):
            try:
                request_interface_capture(interface)
            except LiveCaptureDenied as exc:
                st.error(str(exc))
        note("A start request is refused unless LIVE_CAPTURE_MODE=authorized and the name is on LIVE_ALLOWED_INTERFACES. Even then this build does not open the interface.", "info")

    if session.get("errors"):
        note("Some captures were skipped: " + "; ".join(f"{e.get('scenario')}: {e.get('error')}" for e in session["errors"]), "warn")

    if not session or not summary:
        empty_state("No monitoring session yet", "Choose the laboratory captures and run detection. Existing campaign and graph pages stay on the current dataset until you do.", "📡")
        return

    with st.expander("Capture & session metadata", expanded=False):
        m1, m2 = st.columns([1.2, 1])
        with m1:
            key_values({
                "Session ID": session.get("session_id") or "legacy (v1.0)",
                "Created (UTC)": session.get("created_at_utc") or "not recorded",
                "Dataset": session.get("dataset_name"),
                "Engine version": session.get("engine_version") or engine_ver,
                "Pipeline run": session.get("pipeline_run_id") or "not recorded",
                "Duration (s)": summary.get("duration_seconds", 0),
            })
        with m2:
            sc_stats = pd.DataFrame(session.get("scenario_stats") or [])
            if not sc_stats.empty:
                show_sc = [c for c in ["scenario", "status", "original_packets", "valid_packets", "ignored_packets", "windows", "alerts"] if c in sc_stats.columns]
                st.dataframe(sc_stats[show_sc], width="stretch", hide_index=True)
        inputs = session.get("inputs") or []
        if inputs:
            st.dataframe(pd.DataFrame(inputs), width="stretch", hide_index=True)

    b = da.bundle()
    active = (b.get("dataset") or {}).get("name")
    dataset_matches = bool(active and _session_matches_dataset(session, active))
    if active and not dataset_matches:
        note(f"The saved Live session belongs to dataset '{session.get('dataset_name')}'. The active dataset is '{active}'.", "info")
    elif active:
        live_events = b["events"]
        if not live_events.empty and "source_system" in live_events.columns:
            live_events = live_events[live_events["source_system"] == "ghosttrace_live"]
        st.caption(
            f"Active dataset {active}: {len(live_events):,} persisted Live events · "
            f"{len(b['alerts'])} total alerts · {len(b['campaigns'])} candidate campaigns · "
            f"{b['graph'].number_of_nodes()} graph nodes."
        )
        jump = st.columns(4)
        with jump[0]:
            if st.button("Open events", width="stretch"):
                nav.go("events")
        with jump[1]:
            if st.button("Open threat graph", width="stretch"):
                nav.go("graph")
        with jump[2]:
            if st.button("Open campaigns", width="stretch"):
                nav.go("campaigns")
        with jump[3]:
            if st.button("Open evidence", width="stretch"):
                nav.go("evidence")

    alerts = pd.DataFrame(session.get("alerts") or [])
    if not alerts.empty and "severity" not in alerts.columns and "alert_type" in alerts.columns:
        alerts["severity"] = alerts["alert_type"].map(ALERT_SEVERITY).fillna("medium")
    event_links = pd.DataFrame(session.get("event_links") or [])
    evidence = pd.DataFrame(session.get("evidence") or [])
    incidents = session.get("incidents") or []
    leads = pd.DataFrame(session.get("leads") or [])
    gaps = pd.DataFrame(session.get("gaps") or [])
    windows = pd.DataFrame(session.get("windows") or [])
    correlations = pd.DataFrame(session.get("correlations") or [])

    tab_alerts, tab_events, tab_corr, tab_evidence, tab_incidents, tab_leads = st.tabs(
        ["Detection alerts", "Network events", "Correlations & campaigns", "Evidence", "Incident timelines", "Investigation & export"]
    )

    with tab_alerts:
        if alerts.empty:
            empty_state("No Live alerts", "The detector did not emit port-scan or SYN-burst candidates for this session.", "✓")
        else:
            c_left, c_right = st.columns([1.4, 1])
            with c_left:
                counts = alerts.groupby(["scenario", "alert_type"]).size().reset_index(name="count")
                fig = px.bar(counts, x="scenario", y="count", color="alert_type", title="Alerts by scenario & type")
                st.plotly_chart(style_fig(fig, height=260), width="stretch")
            with c_right:
                sev_counts = alerts["severity"].astype(str).str.lower().value_counts().reset_index()
                sev_counts.columns = ["severity", "count"]
                fig_s = px.bar(sev_counts, x="severity", y="count", color="severity", color_discrete_map=SEVERITY_COLORS, title="Severity classification")
                fig_s.update_layout(xaxis_title=None, yaxis_title=None)
                st.plotly_chart(style_fig(fig_s, height=260, legend=False), width="stretch")
            show = [c for c in ["scenario", "alert_type", "severity", "src_ip", "window_start", "tcp_syn_count", "unique_syn_destination_ports", "status", "evidence"] if c in alerts.columns]
            st.dataframe(alerts[show], width="stretch", hide_index=True)
            st.download_button(
                "Download Live alerts CSV",
                dataframe_to_csv_bytes(alerts[show]),
                file_name="live_alerts.csv",
                mime="text/csv",
            )

    with tab_events:
        if event_links.empty and dataset_matches and not b["events"].empty:
            ev_view = b["events"]
            if "source_system" in ev_view.columns:
                ev_view = ev_view[ev_view["source_system"] == "ghosttrace_live"]
            event_links = ev_view.copy()
        if event_links.empty:
            empty_state("No normalized network events", "Run offline detection to generate normalized GhostTrace LIVE-* events.", "📡")
        else:
            f1, f2 = st.columns(2)
            sev_opts = sorted(event_links["severity"].dropna().astype(str).str.lower().unique()) if "severity" in event_links.columns else []
            picked_sev = f1.multiselect("Filter severity", sev_opts, placeholder="All severities", key="live_ev_sev")
            type_opts = sorted(event_links["event_type"].dropna().astype(str).unique()) if "event_type" in event_links.columns else []
            picked_type = f2.multiselect("Filter event type", type_opts, placeholder="All types", key="live_ev_type")
            filtered = event_links
            if picked_sev and "severity" in filtered.columns:
                filtered = filtered[filtered["severity"].astype(str).str.lower().isin(picked_sev)]
            if picked_type and "event_type" in filtered.columns:
                filtered = filtered[filtered["event_type"].astype(str).isin(picked_type)]
            keep = [c for c in ["event_id", "timestamp", "event_type", "hostname", "source_ip", "destination_ip", "action", "severity", "status", "live_confidence", "live_incident_id", "live_evidence_ids"] if c in filtered.columns]
            st.dataframe(filtered[keep], width="stretch", hide_index=True, height=340)
            st.caption(f"Showing {len(filtered):,} of {len(event_links):,} normalized GhostTrace events. Triage confidence is a fixed heuristic, not a probability.")
            st.download_button(
                "Download normalized events CSV",
                dataframe_to_csv_bytes(filtered[keep]),
                file_name="live_events.csv",
                mime="text/csv",
            )

    with tab_corr:
        panel_title("Live correlations (intra-scenario)")
        if correlations.empty:
            empty_state("No Live correlations", "Correlations require co-occurring rules or distinct events close in time inside the same scenario.", "🔗")
        else:
            st.dataframe(correlations, width="stretch", hide_index=True)
            st.caption("Cross-scenario correlations are deliberately excluded so independent lab captures are never conflated.")
        panel_title("GhostTrace correlated campaigns (active dataset)")
        if not dataset_matches:
            st.caption("Active dataset does not match this Live session. Re-run ingest to inspect campaigns for this session.")
        elif b["campaigns"]:
            cdf = pd.DataFrame([
                {
                    "campaign_id": c["campaign_id"],
                    "risk_score": c["risk_score"],
                    "risk_level": c["risk_level"],
                    "events": c["event_count"],
                    "entities": c["entity_count"],
                    "status": c["investigation_status"],
                }
                for c in b["campaigns"]
            ])
            st.dataframe(cdf, width="stretch", hide_index=True)
        else:
            note(
                "0 candidate campaigns were formed from this Live session. "
                "The laboratory captures target loopback (127.0.0.1) without multi-user external infrastructure, "
                "so GhostTrace's campaign correlator intentionally refuses to fabricate a coordinated external campaign.",
                "info",
            )

    with tab_evidence:
        if evidence.empty:
            empty_state("No evidence records", "Evidence extraction runs only when the detector emits alerts.", "📄")
        else:
            keep = [c for c in ["evidence_id", "scenario", "alert_type", "source_ip", "matching_packets", "destination_port_count", "destination_count", "quality_level", "quality_score", "evidence_status", "independence_status", "is_duplicate"] if c in evidence.columns]
            st.dataframe(evidence[keep], width="stretch", hide_index=True)
            st.caption("Quality scores measure technical data completeness only (0-100). Duplicate observations must not be counted as independent evidence.")
            st.download_button(
                "Download evidence CSV",
                dataframe_to_csv_bytes(evidence[keep]),
                file_name="live_evidence.csv",
                mime="text/csv",
            )

    with tab_incidents:
        if not incidents:
            empty_state("No incidents", "Incident reconstruction needs at least one correlated Live event.", "🕒")
        else:
            picked = st.selectbox(
                "Incident",
                [i["incident_id"] for i in incidents],
                format_func=lambda i: next(f"{x['incident_id']} · {x['scenario']} · {x['source_ip']}" for x in incidents if x["incident_id"] == i),
            )
            incident = next(x for x in incidents if x["incident_id"] == picked)
            key_values({
                "Scenario": incident.get("scenario"),
                "Source": incident.get("source_ip"),
                "Capture": incident.get("capture_file"),
                "First seen": incident.get("first_seen_utc"),
                "Last seen": incident.get("last_seen_utc"),
                "Behaviors": ", ".join(incident.get("behavior_types") or []),
                "Evidence": ", ".join(incident.get("evidence_ids") or []) or "none",
                "Assessment": (incident.get("assessment") or {}).get("conclusion", ""),
            })
            timeline = pd.DataFrame(incident.get("events") or [])
            if not timeline.empty:
                if "timestamp" in timeline.columns and "packet_count" in timeline.columns:
                    plot_df = timeline.copy()
                    plot_df["timestamp"] = pd.to_datetime(plot_df["timestamp"], utc=True, errors="coerce")
                    plot_df = plot_df.dropna(subset=["timestamp"])
                    if not plot_df.empty:
                        plot_df["behaviors_label"] = plot_df["behaviors"].apply(lambda x: ", ".join(x) if isinstance(x, list) else str(x))
                        fig_t = px.scatter(
                            plot_df,
                            x="timestamp",
                            y="packet_count",
                            size="tcp_syn_count" if "tcp_syn_count" in plot_df.columns else None,
                            hover_data=["event_id", "behaviors_label", "tcp_syn_count"],
                            title="Incident timeline (packet volume & initial SYN count)",
                        )
                        fig_t.update_traces(marker_color=COLORS["cyan"])
                        st.plotly_chart(style_fig(fig_t, height=240, legend=False), width="stretch")
                keep = [c for c in ["event_id", "timestamp", "behaviors", "packet_count", "tcp_syn_count", "evidence_ids", "status"] if c in timeline.columns]
                st.dataframe(timeline[keep], width="stretch", hide_index=True)
            relations = pd.DataFrame(incident.get("relations") or [])
            if not relations.empty:
                panel_title("Live correlations inside this incident")
                st.dataframe(relations, width="stretch", hide_index=True)

    with tab_leads:
        if leads.empty and gaps.empty and windows.empty:
            empty_state("No investigation output", "Leads and gaps are produced from Live evidence and incidents.", "🔎")
        if not leads.empty:
            panel_title("Investigation leads")
            st.dataframe(leads, width="stretch", hide_index=True)
        if not gaps.empty:
            panel_title("Investigation gaps")
            st.dataframe(gaps, width="stretch", hide_index=True)
        if not windows.empty:
            panel_title("Feature windows (10 s)")
            keep_w = [c for c in ["scenario", "src_ip", "window_start", "packet_count", "tcp_syn_count", "tcp_syn_ratio", "unique_syn_destination_ports", "dns_query_count"] if c in windows.columns]
            st.dataframe(windows[keep_w], width="stretch", hide_index=True, height=260)
        panel_title("Session exports")
        md_report = export_session_report_markdown(session)
        sid = session.get("session_id") or "live_session"
        footer = "GhostTrace - offline laboratory capture - candidate findings require analyst verification"
        ex1, ex2, ex3 = st.columns(3)
        ex1.download_button("Report PDF", report_pdf_bytes(f"GhostTrace Live Report - {sid}", md_report, footer=footer), file_name=f"{sid}.pdf", mime="application/pdf", width="stretch")
        ex2.download_button("Report Markdown", md_report, file_name=f"{sid}.md", mime="text/markdown", width="stretch")
        ex3.download_button("Session JSON", json.dumps(session, indent=2, default=str), file_name=f"{sid}.json", mime="application/json", width="stretch")
