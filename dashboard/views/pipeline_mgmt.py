"""Data & Pipeline: the guided workflow  1) Data  ->  2) Attacks  ->  3) Detection  (+ history & snapshots)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict

import pandas as pd
import plotly.express as px
import streamlit as st

from config.settings import settings
from dashboard import data_access as da
from dashboard import nav
from dashboard.components.ui import esc, kpi_card, note, page_header, panel_title, style_fig
from database.backup import database_has_data, list_snapshots, restore_snapshot
from src.data_generator.generator import SyntheticDatasetGenerator
from src.ingestion.loader import UnsafeUploadError, load_events_file, load_events_file_safe
from src.pipeline import run_full_pipeline
from src.preprocessing.preprocessor import preprocess_events

PRESETS: Dict[str, Dict[str, Any]] = {
    "Balanced (default)": dict(events=10000, campaigns=2, camp_ratio=5, iso_ratio=3, desc="2 coordinated campaigns hidden in 10,000 events, as used in the main experiments."),
    "Single stealth campaign": dict(events=5000, campaigns=1, camp_ratio=5, iso_ratio=3, desc="One campaign in a smaller dataset: the hardest case for correlation."),
    "Multi-campaign": dict(events=10000, campaigns=4, camp_ratio=5, iso_ratio=3, desc="4 simultaneous campaigns sharing the same organisation."),
    "High noise": dict(events=5000, campaigns=1, camp_ratio=5, iso_ratio=8, desc="Many isolated anomalies that look suspicious but are unrelated."),
    "Low signal (large)": dict(events=15000, campaigns=2, camp_ratio=2, iso_ratio=3, desc="Campaign activity is only 2% of a large dataset."),
    "Custom": dict(events=10000, campaigns=2, camp_ratio=5, iso_ratio=3, desc="Set every parameter yourself."),
}

PHASES = {
    "deliver": "1 · Phishing email delivered",
    "login_failed": "2 · Credential attempts",
    "resolve": "3 · DNS lookup of malicious domain",
    "outbound_post": "4 · C2 / exfiltration POST",
    "beacon": "5 · Post-compromise activity",
    "sensitive_read": "5 · Post-compromise activity",
}


def _expected_split(n: int, k: int, cr: float, ir: float) -> Dict[str, int]:
    """Mirror of the generator's size arithmetic so the user sees the split BEFORE generating."""
    n_camp = max(20, int(n * cr))
    per = max(10, n_camp // max(1, k))
    actual = per * max(1, k)
    iso = max(10, int(n * ir))
    return {"Normal activity": max(0, n - actual - iso), "Coordinated attack events": actual, "Isolated anomalies": iso}


def _stage(df: pd.DataFrame, name: str, source: str) -> None:
    st.session_state["staged"] = {"df": df, "name": name, "source": source}
    st.session_state.pop("last_run", None)


def render() -> None:
    page_header("Data & Pipeline", "Follow the workflow: ① data → ② attacks → ③ detection. Nothing touches the database until you run detection.", ["Guided workflow"])
    b = da.bundle()
    has_db = database_has_data()
    staged = st.session_state.get("staged")

    # ---- stepper
    in_db = not b["events"].empty
    s_data = staged is not None or in_db
    s_det = in_db
    ds_name = (b["dataset"] or {}).get("name", "")
    data_sub = (f"staged: {staged['name']}" if staged is not None else f"in database: {ds_name}") if s_data else "not prepared"
    steps = [("① Data", data_sub, s_data),
             ("② Attacks", "inspect injected scenarios" if s_data else "waiting for data", s_data),
             ("③ Detection", f"{len(b['campaigns'])} candidate campaigns in database" if s_det else "not run yet", s_det)]
    cols = st.columns(3)
    for c, (t, sub, done) in zip(cols, steps):
        with c:
            kpi_card(t, "DONE" if done else "TODO", sub, "#22c55e" if done else "#475569")

    t1, t2, t3, t4 = st.tabs(["① Generate / load data", "② Attack scenarios", "③ Run detection", "History & snapshots"])

    # ======================================================== ① DATA
    with t1:
        mode = st.radio("Source", ["Generate synthetic data", "Load a saved dataset", "Upload CSV / JSON / JSONL"], horizontal=True, label_visibility="collapsed")
        if mode == "Generate synthetic data":
            preset_name = st.selectbox("Scenario", list(PRESETS), help="Presets only change real generator parameters.")
            p = PRESETS[preset_name]
            st.caption(p["desc"])
            custom = preset_name == "Custom"
            c1, c2, c3, c4, c5 = st.columns(5)
            n = c1.number_input("Events", 500, 50000, p["events"], 500, disabled=not custom and False)
            k = c2.number_input("Attack campaigns", 1, 5, p["campaigns"])
            cr = c3.slider("Attack share %", 1, 10, p["camp_ratio"])
            ir = c4.slider("Isolated anomalies %", 1, 10, p["iso_ratio"])
            seed = c5.number_input("Random seed", 1, 99999, 42)
            split = _expected_split(int(n), int(k), cr / 100, ir / 100)
            labels = {k: f"{k}: {v:,}" for k, v in split.items()}
            fig = px.bar(pd.DataFrame({"part": [labels[k] for k in split], "events": list(split.values())}), x="events", y=["x"] * 3, color="part", orientation="h",
                         color_discrete_sequence=["#22c55e", "#ef4444", "#f59e0b"])
            fig.update_layout(yaxis=dict(visible=False), xaxis_title=None, barmode="stack", margin=dict(l=8, r=8, t=28, b=28))
            st.plotly_chart(style_fig(fig, 130), width="stretch")
            if st.button("Generate dataset", type="primary", icon=":material/science:"):
                with st.spinner("Generating events..."):
                    gen = SyntheticDatasetGenerator(seed=int(seed))
                    df = gen.generate(num_events=int(n), num_campaigns=int(k), campaign_ratio=cr / 100, isolated_ratio=ir / 100)
                    name = f"ghosttrace_s{int(seed)}_n{int(n)}_c{int(k)}"
                    gen.export_dataset(df, name=name)
                _stage(df, name, "generated")
                st.rerun()
        elif mode == "Load a saved dataset":
            files = sorted([f for f in settings.generated_dir.glob("*") if f.suffix in (".csv", ".json", ".jsonl")], key=lambda f: f.stat().st_mtime, reverse=True)
            if not files:
                note("No saved dataset yet. Generate one first.", "warn")
            else:
                pick = st.selectbox("Saved dataset", files, format_func=lambda f: f"{f.name}  ({f.stat().st_size / 1e6:.1f} MB)")
                if st.button("Load dataset", type="primary"):
                    try:
                        _stage(load_events_file(pick), pick.stem, "generated")
                        st.rerun()
                    except Exception as exc:  # noqa: BLE001
                        st.error(f"Could not load file: {exc}")
        else:
            note("Files are parsed as data only (never executed). Limits: .csv/.json/.jsonl, 50 MB, 200,000 rows. Required columns: timestamp, event_type.", "info")
            up = st.file_uploader("Security events file", type=["csv", "json", "jsonl"])
            if up is not None:
                try:
                    df = load_events_file_safe(up.getvalue(), up.name)
                    st.success(f"Parsed {len(df):,} rows, {len(df.columns)} columns.")
                    if st.button("Use this file", type="primary"):
                        _stage(df, re.sub(r"[^A-Za-z0-9_.-]", "_", Path(up.name).stem)[:60] or "upload", "uploaded")
                        st.rerun()
                except UnsafeUploadError as exc:
                    st.error(str(exc))

        staged = st.session_state.get("staged")
        if staged is not None:
            df = staged["df"]
            panel_title(f"Staged dataset: {staged['name']}")
            valid, invalid, rep = preprocess_events(df)
            m = st.columns(5)
            m[0].metric("Rows", f"{rep.total_records:,}")
            m[1].metric("Valid", f"{rep.valid_records:,}")
            m[2].metric("Invalid", f"{rep.invalid_records:,}")
            m[3].metric("Duplicates", f"{rep.duplicate_records:,}")
            m[4].metric("Event types", df["event_type"].nunique() if "event_type" in df else 0)
            st.dataframe(df.drop(columns=[c for c in ("ground_truth_label", "ground_truth_campaign") if c in df.columns]).head(12), width="stretch", height=260)
            if not invalid.empty:
                with st.expander(f"{len(invalid)} invalid rows (not analysed)"):
                    st.dataframe(invalid.head(50), width="stretch")
            note("Dataset is staged in memory. Next: look at the attacks (tab ②) or go straight to detection (tab ③).", "ok")

    # ======================================================== ② ATTACKS
    with t2:
        src = None
        if staged is not None and "ground_truth_campaign" in staged["df"].columns:
            src, src_name = staged["df"], staged["name"]
        elif not b["events"].empty and b["events"]["ground_truth_campaign"].notna().any():
            src, src_name = b["events"], (b["dataset"] or {}).get("name", "database")
        if src is None:
            note("No attack information available. Generate synthetic data first; uploaded real logs carry no ground truth.", "warn")
        else:
            note("These attacks are known ONLY because the data is simulated. Detectors never see these labels; they are used afterwards to score the results.", "warn")
            work = src.copy()
            work["timestamp"] = pd.to_datetime(work["timestamp"])
            camp = work[work["ground_truth_label"] == "coordinated_campaign"]
            iso = int((work["ground_truth_label"] == "isolated_anomaly").sum())
            c = st.columns(4)
            c[0].metric("Dataset", src_name)
            c[1].metric("Attack campaigns", camp["ground_truth_campaign"].nunique())
            c[2].metric("Attack events", len(camp))
            c[3].metric("Isolated anomalies (decoys)", iso)
            for name, g in camp.groupby("ground_truth_campaign"):
                with st.expander(f"{name} · {len(g)} events · {g['timestamp'].min():%b %d %H:%M} → {g['timestamp'].max():%H:%M}", expanded=(name == sorted(camp['ground_truth_campaign'].unique())[0])):
                    a, bcol = st.columns([1, 2])
                    with a:
                        st.markdown("**Targeted users**  \n" + ", ".join(f"`{u}`" for u in sorted(g["user_id"].dropna().unique())))
                        st.markdown("**Attacker domain**  \n" + ", ".join(f"`{d}`" for d in sorted(g["domain"].dropna().unique())))
                        st.markdown("**C2 servers**  \n" + ", ".join(f"`{d}`" for d in sorted(g["destination_ip"].dropna().unique())))
                        st.caption("Each event looks ordinary on its own. Only the shared domain, IPs and the 90-minute burst reveal the operation.")
                    with bcol:
                        g = g.assign(phase=g["action"].map(PHASES).fillna("other"))
                        order = sorted(g["phase"].unique())
                        fig = px.scatter(g, x="timestamp", y="phase", color="severity", category_orders={"phase": order},
                                         color_discrete_map={"critical": "#ef4444", "high": "#f97316", "medium": "#f59e0b", "low": "#22c55e"},
                                         hover_data=["event_type", "user_id", "destination_ip"])
                        fig.update_traces(marker=dict(size=7, opacity=.8))
                        fig.update_layout(yaxis_title=None, xaxis_title=None)
                        st.plotly_chart(style_fig(fig, 250), width="stretch", key=f"atk_{name}")
            ph = camp.assign(phase=camp["action"].map(PHASES).fillna("other"))["phase"].value_counts().sort_index().reset_index()
            ph.columns = ["Attack phase", "Events"]
            panel_title("Attack kill-chain across all campaigns")
            st.dataframe(ph, width="stretch", hide_index=True)

    # ======================================================== ③ DETECTION
    with t3:
        if staged is None:
            note("Prepare data in tab ① first (the staged dataset is what detection will analyse).", "warn")
        else:
            st.markdown(f"Dataset to analyse: **{esc(staged['name'])}** · {len(staged['df']):,} rows")
            with st.expander("Detection parameters (defaults reproduce the published experiments)"):
                a, b2, c2 = st.columns(3)
                contamination = a.slider("Isolation Forest contamination", 0.01, 0.15, float(settings.isolation_forest_contamination), 0.005)
                window = b2.slider("Temporal window (min)", 10, 240, int(settings.temporal_window_minutes), 10)
                wg = c2.slider("Weight: graph", 0.0, 1.0, float(settings.weight_graph), 0.05)
                wa = c2.slider("Weight: anomaly", 0.0, 1.0, float(settings.weight_anomaly), 0.05)
                wt = c2.slider("Weight: temporal", 0.0, 1.0, float(settings.weight_temporal), 0.05)
                st.caption("Weights are normalised to sum to 1. They only change campaign risk SCORES and ranking; heuristic, not calibrated.")
            snapshot, confirmed = True, True
            if has_db:
                note("The database already holds an analysed dataset. Running detection REPLACES it.", "warn")
                snapshot = st.checkbox("Save a snapshot of the current database first (recommended)", value=True)
                confirmed = st.checkbox("I understand the active dataset will be replaced", value=False)
            if st.button("Run detection pipeline", type="primary", icon=":material/play_arrow:", disabled=not confirmed):
                bar = st.progress(0.0, text="Starting...")
                log = st.empty()
                lines = []

                def cb(stage: str, frac: float) -> None:
                    bar.progress(min(1.0, frac), text=stage)
                    lines.append(f"{frac * 100:3.0f}%  {stage}")
                    log.code("\n".join(lines[-8:]), language=None)

                try:
                    res = run_full_pipeline(staged["df"], dataset_name=staged["name"], source_type=staged["source"], contamination=contamination,
                                            window_minutes=window, weight_graph=wg, weight_anomaly=wa, weight_temporal=wt,
                                            progress_callback=cb, snapshot_before=snapshot and has_db)
                    da.clear_caches()
                    ev = res["evaluation"]
                    st.session_state["last_run"] = {
                        "run_id": res["run_id"], "events": res["preprocessing_report"].valid_records, "entities": len(res["entities"]),
                        "edges": len(res["relationships"]), "alerts": len(res["alerts"]), "anomalies": int(res["model_info"]["anomalies_detected"]),
                        "communities": len(res["communities"]), "bursts": len(res["temporal_info"].get("bursts", [])), "campaigns": len(res["campaigns"]),
                        "eval": ev if ev.get("evaluated") else None,
                    }
                    st.rerun()
                except Exception as exc:  # noqa: BLE001
                    bar.empty()
                    st.error(f"Pipeline failed: {type(exc).__name__}: {exc}. The database was not modified (single transaction). See History.")

        lr = st.session_state.get("last_run")
        if lr:
            panel_title(f"Detection finished · {lr['run_id']}")
            cols = st.columns(6)
            for col, (lab, key) in zip(cols, [("Events", "events"), ("Entities", "entities"), ("Graph edges", "edges"), ("Rule alerts", "alerts"), ("ML anomalies", "anomalies"), ("Candidate campaigns", "campaigns")]):
                col.metric(lab, f"{lr[key]:,}")
            st.markdown(f"Louvain found **{lr['communities']}** communities and temporal analysis flagged **{lr['bursts']}** burst windows.")
            if lr["eval"]:
                e = lr["eval"]
                a_, b_, c_ = e["approach_a_isolated"], e["approach_b_graph_correlation"], e["campaign_level"]
                st.markdown(f"**Scored against the simulated attacks:** isolated ML precision **{a_['precision']}**/recall **{a_['recall']}** · graph correlation precision **{b_['precision']}**/recall **{b_['recall']}** · {c_['matched_gt_campaigns']} of {c_['gt_campaigns']} real campaigns found among {c_['pred_campaigns']} candidates.")
            g1, g2, g3 = st.columns(3)
            if g1.button("Open Command Center", icon=":material/dashboard:"):
                nav.go("command")
            if g2.button("Explore the Threat Graph", icon=":material/hub:"):
                nav.go("graph")
            if g3.button("Review campaigns", icon=":material/radar:"):
                nav.go("campaigns")

    # ======================================================== HISTORY
    with t4:
        panel_title("Pipeline execution history")
        runs = b["runs"]
        if not runs:
            st.caption("No run recorded yet.")
        else:
            rows = [{"run": r["run_id"], "dataset": r["dataset"], "status": r["status"], "started": r["started_at"], "seconds": r["duration_s"],
                     "campaigns": r["stats"].get("campaigns"), "alerts": r["stats"].get("alerts"), "error": r["error"]} for r in runs]
            st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        panel_title("Database snapshots")
        snaps = list_snapshots()
        if not snaps:
            st.caption("No snapshot yet. One is created automatically before a run replaces existing data.")
        else:
            st.dataframe(pd.DataFrame(snaps), width="stretch", hide_index=True)
            sel = st.selectbox("Snapshot to restore", [s["name"] for s in snaps])
            ok = st.checkbox("Restore this snapshot (current database is snapshotted first)")
            if st.button("Restore snapshot", disabled=not ok):
                restore_snapshot(sel)
                da.clear_caches()
                st.success("Snapshot restored.")
                st.rerun()
