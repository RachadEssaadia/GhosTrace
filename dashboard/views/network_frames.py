"""Network Frames: decode offline packet captures (tshark CSV) into readable lines."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.components.ui import empty_state, key_values, kpi_card, note, page_header, panel_title, style_fig
from dashboard.styles.theme import COLORS
from src.live.service import OFFLINE_SCENARIOS, captures_root

FLAGS = [(0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"), (0x01, "FIN"), (0x04, "RST"), (0x20, "URG")]
MEANINGS = {
    "SYN": "Connection request (first step of the TCP handshake)",
    "SYN ACK": "Connection accepted by the destination",
    "ACK": "Acknowledgement of received data",
    "ACK PSH": "Data sent",
    "FIN ACK": "Normal closing of the connection",
    "RST": "Connection reset",
    "RST ACK": "Connection refused or reset",
}
REQUIRED = {"frame.number", "frame.time_epoch", "frame.len"}


def _flags(value: str) -> str:
    try:
        bits = int(value, 16)
    except (TypeError, ValueError):
        return ""
    return " ".join(name for bit, name in FLAGS if bits & bit)


def decode(raw: pd.DataFrame) -> pd.DataFrame:
    """Turn raw tshark columns (all strings) into one readable row per frame."""
    def col(name: str) -> pd.Series:
        return raw[name].fillna("") if name in raw else pd.Series("", index=raw.index)

    def first(a: str, b: str) -> pd.Series:
        return col(a).where(col(a) != "", col(b))

    out = pd.DataFrame(index=raw.index)
    out["frame"] = pd.to_numeric(col("frame.number"), errors="coerce")
    epoch = pd.to_numeric(col("frame.time_epoch"), errors="coerce")
    out["seconds"] = (epoch - epoch.min()).round(6)
    out["protocol"] = "Other"
    out.loc[col("tcp.srcport") != "", "protocol"] = "TCP"
    out.loc[col("udp.srcport") != "", "protocol"] = "UDP"
    out.loc[col("dns.qry.name") != "", "protocol"] = "DNS"
    out["source"] = first("ip.src", "ipv6.src")
    out["src_port"] = first("tcp.srcport", "udp.srcport")
    out["destination"] = first("ip.dst", "ipv6.dst")
    out["dst_port"] = first("tcp.dstport", "udp.dstport")
    out["flags"] = col("tcp.flags").map(_flags)
    out["bytes"] = pd.to_numeric(col("frame.len"), errors="coerce")
    out["meaning"] = out["flags"].map(MEANINGS).fillna("")
    dns = out["protocol"] == "DNS"
    out.loc[dns, "meaning"] = "DNS lookup for " + col("dns.qry.name")[dns]
    return out


def render() -> None:
    page_header("Network Frames", "Read each captured packet: who sent it, to which port, and what it means.", synthetic=False)
    root = captures_root()
    present = {n: root / p for n, p in OFFLINE_SCENARIOS.items() if (root / p).is_file()}
    c1, c2 = st.columns(2)
    name = c1.selectbox("Bundled capture", list(present), key="nf_capture") if present else None
    upload = c2.file_uploader("Or open your own tshark CSV", type="csv", key="nf_upload")
    source = upload or (present.get(name) if name else None)
    if source is None:
        empty_state("No capture to read", "Upload a tshark CSV export to see its frames.", "📡")
        return
    try:
        raw = pd.read_csv(source, dtype=str)
    except (ValueError, OSError) as exc:
        st.error(f"This file could not be read as CSV: {exc}")
        return
    missing = REQUIRED - set(raw.columns)
    if missing or raw.empty:
        st.error("The file needs rows and these columns: " + ", ".join(sorted(REQUIRED)))
        return
    df = decode(raw)

    k = st.columns(4)
    with k[0]:
        kpi_card("Frames", f"{len(df):,}", f"over {df['seconds'].max():.2f} s")
    with k[1]:
        kpi_card("Volume", f"{df['bytes'].sum() / 1024:,.1f} KB", "total frame length", COLORS["blue"])
    with k[2]:
        kpi_card("Connection requests", f"{(df['flags'] == 'SYN').sum():,}", "SYN without ACK", COLORS["suspicious"])
    with k[3]:
        kpi_card("Resets", f"{df['flags'].str.contains('RST').sum():,}", "RST frames", COLORS["critical"])

    f1, f2, f3 = st.columns([1, 1, 2])
    protos = f1.multiselect("Protocol", sorted(df["protocol"].unique()), placeholder="All", key="nf_proto")
    flags = f2.multiselect("TCP flags", sorted(x for x in df["flags"].unique() if x), placeholder="All", key="nf_flags")
    query = f3.text_input("Search address, port or meaning", key="nf_q").strip()
    view = df
    if protos:
        view = view[view["protocol"].isin(protos)]
    if flags:
        view = view[view["flags"].isin(flags)]
    if query:
        text = view[["source", "src_port", "destination", "dst_port", "meaning"]]
        view = view[text.apply(lambda s: s.str.contains(query, case=False, regex=False)).any(axis=1)]
    if view.empty:
        note("No frame matches these filters.", "info")
        return

    size = 200
    pages = -(-len(view) // size)
    page = st.number_input(f"Page (of {pages})", 1, pages, key=f"nf_page_{pages}")
    shown = view.iloc[(page - 1) * size: page * size]
    picked = st.dataframe(shown, width="stretch", hide_index=True, height=380, on_select="rerun",
                          selection_mode="single-row", key="nf_table")
    rows = picked.selection.rows if picked and picked.selection else []
    if rows and rows[0] < len(shown):
        r = shown.iloc[rows[0]]
        panel_title(f"Frame {int(r['frame'])}")
        note(r["meaning"] or f"{r['protocol']} frame", "info")
        key_values({"From": f"{r['source']} port {r['src_port']}", "To": f"{r['destination']} port {r['dst_port']}",
                    "Flags": r["flags"] or "none", "Size": f"{r['bytes']} bytes", "Time": f"+{r['seconds']} s"})
    else:
        st.caption("Select a row to read the full frame.")

    counts = view["flags"].where(view["flags"] != "", view["protocol"]).value_counts().reset_index()
    counts.columns = ["type", "frames"]
    st.plotly_chart(style_fig(px.bar(counts, x="frames", y="type", orientation="h", title="Frames by type"), 260, False), width="stretch")
