"""Page 2: Security Event Explorer."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard import data_access as da
from dashboard import nav
from dashboard.components.ui import badge, esc, key_values, note, page_header, panel_title, risk_badge
from src.graph_engine.graph_view import entities_for_event, events_for_entity

SEARCH_COLS = ["event_id", "user_id", "email", "domain", "url", "source_ip", "destination_ip", "hostname", "description"]
SHOW_COLS = ["timestamp", "event_type", "severity", "user_id", "source_ip", "destination_ip", "domain", "anomaly_score", "alert_count", "campaigns"]


def _set_entity(eid: str) -> None:
    st.session_state["ev_entity"] = eid
    st.session_state["ev_page"] = 1


def _clear_entity() -> None:
    st.session_state["ev_entity"] = ""
    st.session_state["ev_page"] = 1


def _log_line(r: dict) -> str:
    """One event as a single readable line. All values are escaped (log data is untrusted)."""
    def val(key: str) -> str:
        v = r.get(key)
        return "" if v is None or pd.isna(v) else str(v)

    level = val("severity").lower()
    cls = level if level in ("critical", "high", "medium", "low") else "info"
    who = val("user_id") or val("source_ip") or "unknown source"
    target = val("domain") or val("destination_ip") or val("hostname")
    route = f"{who} → {target}" if target else who
    return (f'<div class="gt-log-row {cls}"><span>{r["timestamp"]:%b %d %H:%M:%S}</span>'
            f'<span class="gt-badge {cls}">{esc(level or "info")}</span>'
            f'<div><b>{esc(val("event_type").replace("_", " "))}</b> · {esc(route)}'
            f'<small>{esc(val("description"))}</small></div></div>')


def render() -> None:
    b = da.bundle()
    ev = b["events"]
    page_header("Security Event Explorer", "Search, filter and inspect individual events, then jump to the graph or the campaign they belong to.")
    if ev.empty:
        note("No events loaded. Run the pipeline from Data & Pipeline first.", "warn")
        return

    c1, c2, c3 = st.columns([2, 1.4, 1.4])
    q = c1.text_input("Search", placeholder="user_045, 185.220..., login-verify, EVT-...", key="ev_q")
    types = c2.multiselect("Event type", sorted(ev["event_type"].unique()), key="ev_types", placeholder="All")
    sevs = c3.multiselect("Severity", ["critical", "high", "medium", "low"], key="ev_sevs", placeholder="All")
    d1, d2, d3, d4 = st.columns([1.5, 1.6, 1, 1])
    dmin, dmax = ev["timestamp"].min().date(), ev["timestamp"].max().date()
    rng = d1.date_input("Date", (dmin, dmax), min_value=dmin, max_value=dmax, key="ev_dates")
    ent = d2.text_input("Entity (Type:value)", key="ev_entity", placeholder="e.g. IP:185.220.22.93 or User:user_045")
    only_anom = d3.toggle("Anomalies only", key="ev_anom")
    only_alert = d3.toggle("With alerts only", key="ev_alert")
    camps = ["All"] + [c["campaign_id"] for c in b["campaigns"]]
    camp = d4.selectbox("Campaign", camps, key="ev_camp")
    s1, s2, s3 = st.columns([1.5, 1, 1])
    sort_col = s1.selectbox("Sort by", ["timestamp", "anomaly_score", "alert_count", "severity", "event_type", "user_id"], key="ev_sort")
    desc = s2.toggle("Descending", value=True, key="ev_desc")
    size = s3.selectbox("Rows per page", [25, 50, 100], key="ev_size")

    f = ev
    if isinstance(rng, (tuple, list)) and len(rng) == 2:
        f = f[(f["timestamp"].dt.date >= rng[0]) & (f["timestamp"].dt.date <= rng[1])]
    if types:
        f = f[f["event_type"].isin(types)]
    if sevs:
        f = f[f["severity"].isin(sevs)]
    if only_anom:
        f = f[f["is_anomaly"]]
    if only_alert:
        f = f[f["alert_count"] > 0]
    if camp != "All":
        f = f[f["campaigns"].str.contains(camp, regex=False)]
    if ent.strip():
        f = events_for_entity(f, ent.strip()) if ":" in ent else f[f[SEARCH_COLS].astype(str).apply(lambda s: s.str.contains(ent.strip(), case=False, regex=False)).any(axis=1)]
    if q.strip():
        f = f[f[SEARCH_COLS].astype(str).apply(lambda s: s.str.contains(q.strip(), case=False, regex=False)).any(axis=1)]
    if sort_col == "severity":
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        f = f.assign(_s=f["severity"].map(order).fillna(9)).sort_values("_s", ascending=desc).drop(columns="_s")
    else:
        f = f.sort_values(sort_col, ascending=not desc, na_position="last")

    total = len(f)
    pages = max(1, -(-total // size))
    st.session_state["ev_page"] = min(st.session_state.get("ev_page", 1), pages)
    h1, h2, h3, h4 = st.columns([2.2, 1, 1, 1])
    h1.markdown(f"**{total:,}** events match · {int(f['is_anomaly'].sum()):,} anomalous · {int((f['alert_count'] > 0).sum()):,} with alerts")
    page = h2.number_input("Page", 1, pages, key="ev_page")
    h3.download_button("Download CSV", __import__("src.reporting.exporter", fromlist=["x"]).dataframe_to_csv_bytes(f.drop(columns=["ground_truth_label", "ground_truth_campaign"], errors="ignore").head(50000)),
                       file_name="ghosttrace_events.csv", mime="text/csv", width="stretch")
    if ent.strip():
        h4.button("Clear entity filter", on_click=_clear_entity, width="stretch")

    view = f.iloc[(page - 1) * size: page * size]
    ev_sel = st.dataframe(
        view[SHOW_COLS].rename(columns={"alert_count": "alerts"}), width="stretch", height=380, hide_index=True,
        on_select="rerun", selection_mode="single-row", key="ev_table",
        column_config={"anomaly_score": st.column_config.ProgressColumn("anomaly", min_value=0, max_value=100, format="%.0f"),
                       "timestamp": st.column_config.DatetimeColumn("time", format="MMM DD HH:mm:ss")},
    )
    with st.expander("Readable log (this page)", expanded=True):
        levels = st.pills("Show levels", ["critical", "high", "medium", "low"], selection_mode="multi", key="ev_log_levels")
        records = [r for r in view.to_dict("records") if not levels or r["severity"] in levels]
        st.markdown(f'<div class="gt-log">{"".join(_log_line(r) for r in records) or "No event at this level on this page."}</div>', unsafe_allow_html=True)
    rows = ev_sel.selection.rows if ev_sel and ev_sel.selection else []
    if not rows:
        st.caption("Select a row to inspect the event, its entities, alerts and campaigns.")
        return
    row = view.iloc[rows[0]]
    panel_title(f"Event {row['event_id']}")
    left, right = st.columns([1.2, 1])
    with left:
        st.markdown(f"{risk_badge(str(row['severity']))} {badge('anomaly' if row['is_anomaly'] else 'normal', 'high' if row['is_anomaly'] else 'ok')}", unsafe_allow_html=True)
        key_values({"Time": row["timestamp"], "Type": row["event_type"], "Action": row.get("action"), "Status": row.get("status"),
                    "User": row.get("user_id"), "Source IP": row.get("source_ip"), "Dest IP": row.get("destination_ip"),
                    "Domain": row.get("domain"), "URL": row.get("url"), "Host": row.get("hostname"), "System": row.get("source_system"),
                    "Anomaly score": row.get("anomaly_score")})
        st.markdown(f"**Description:** {esc(row.get('description'))}", unsafe_allow_html=True)
        if st.checkbox("Show synthetic evaluation labels (hidden from detectors)", key="ev_gt"):
            st.code(f"ground_truth_label = {row.get('ground_truth_label')}\nground_truth_campaign = {row.get('ground_truth_campaign')}")
    with right:
        panel_title("Related entities")
        for eid in entities_for_event(row.to_dict()):
            a, b_, c_ = st.columns([2.6, 1, 1])
            a.markdown(f"`{eid}`")
            if b_.button("Graph", key=f"g_{eid}", help="Open in the threat graph"):
                nav.go("graph", graph_focus=eid)
            c_.button("Filter", key=f"f_{eid}", on_click=_set_entity, args=(eid,), help="Show all events for this entity")
        al = [a for a in b["alerts"] if a["event_id"] == row["event_id"]]
        panel_title(f"Associated alerts ({len(al)})")
        for a in al[:6]:
            st.markdown(f"{risk_badge(a['severity'].title())} {esc(a['title'])}", unsafe_allow_html=True)
        if not al:
            st.caption("No rule alert on this event.")
        cids = [c for c in str(row.get("campaigns") or "").split(", ") if c]
        panel_title(f"Candidate campaigns ({len(cids)})")
        for cid in cids:
            if st.button(f"Open {cid}", key=f"c_{cid}"):
                nav.go("campaigns", selected_campaign=cid)
