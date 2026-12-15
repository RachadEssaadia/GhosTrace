"""Page 7: Model Laboratory. Displays REAL experiment files from data/results (never hard-coded numbers)."""

from __future__ import annotations

import json
import shutil

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from config.settings import settings
from dashboard import data_access as da
from dashboard.components.ui import note, page_header, panel_title, style_fig
from src.evaluation.experiment_log import read_experiment_log
from src.evaluation.model_lab import MODEL_ORDER, run_evidence_triage, run_generalization, run_model_comparison

PROTOCOL = pd.DataFrame([
    {"Experiment": "Training", "Seed(s)": "-", "Purpose": "None. Isolation Forest is unsupervised and is fitted on each dataset's own unlabeled features; weights and thresholds are hand-set (no supervised training).", "Labels used for": "-"},
    {"Experiment": "Validation", "Seed(s)": "101", "Purpose": "Calibrating thresholds (min_campaign_risk, rarity) and comparing configurations.", "Labels used for": "scoring only"},
    {"Experiment": "Test", "Seed(s)": "42", "Purpose": "Reporting results of the calibrated configurations.", "Labels used for": "scoring only"},
    {"Experiment": "Robustness", "Seed(s)": "10 seeds (incl. 42 and 101)", "Purpose": "Variance of the full model across random datasets. Not fully independent of validation/test, because it includes both seeds.", "Labels used for": "scoring only"},
    {"Experiment": "Synthetic generalization", "Seed(s)": "2026", "Purpose": "Different dataset shapes (size, number of campaigns, noise) never used for tuning.", "Labels used for": "scoring only"},
])


def _csv(name: str) -> pd.DataFrame:
    return da.results_csv(name)


def render() -> None:
    page_header("Model Laboratory", "Compare detection approaches using the recorded experiment files. All datasets are synthetic.", ["Reproducible experiments"])
    note("Synthetic data only. These numbers describe behaviour on simulated telemetry and are NOT a claim of production detection accuracy.", "warn")
    with st.expander("Experimental protocol (training / validation / test / generalization)", expanded=False):
        st.dataframe(PROTOCOL, width="stretch", hide_index=True)

    tabs = st.tabs(["Six-model comparison", "Ablation", "Seed robustness", "External generalization", "Evidence triage", "Experiment log"])

    # ---------------------------------------------------------------- comparison
    with tabs[0]:
        df = _csv("MODEL_LAB_COMPARISON.csv")
        if st.button("Re-run six-model comparison (≈10 s)", key="run_cmp"):
            with st.spinner("Running 6 approaches on validation (101) and test (42) datasets..."):
                run_model_comparison()
            st.rerun()
        if df.empty:
            note("No comparison file yet. Click the button above to produce it.", "info")
        else:
            c1, c2 = st.columns(2)
            split = c1.segmented_control("Split", ["test", "validation"], default="test", key="lab_split") or "test"
            target = c2.segmented_control("Ground-truth target", ["coordinated_campaign", "any_malicious"], default="coordinated_campaign", key="lab_target") or "coordinated_campaign"
            d = df[(df["split"] == split) & (df["target"] == target)].copy()
            d["model"] = pd.Categorical(d["model"], MODEL_ORDER, ordered=True)
            d = d.sort_values("model")
            show = d[["model", "precision", "recall", "f1_score", "false_positives", "false_negatives", "fpr", "campaigns_detected", "campaign_precision", "campaign_recall"]]
            st.dataframe(show, width="stretch", hide_index=True,
                         column_config={k: st.column_config.ProgressColumn(k, min_value=0, max_value=1, format="%.3f") for k in ("precision", "recall", "f1_score")})
            long = d.melt(id_vars="model", value_vars=["precision", "recall", "f1_score"], var_name="metric")
            a, b = st.columns(2)
            with a:
                st.plotly_chart(style_fig(px.bar(long, x="model", y="value", color="metric", barmode="group").update_layout(xaxis_title=None, yaxis_title=None), 330), width="stretch")
            with b:
                fp = d.melt(id_vars="model", value_vars=["false_positives", "false_negatives"], var_name="error")
                st.plotly_chart(style_fig(px.bar(fp, x="model", y="value", color="error", barmode="group", color_discrete_map={"false_positives": "#f59e0b", "false_negatives": "#ef4444"}).update_layout(xaxis_title=None, yaxis_title="events"), 330), width="stretch")
            panel_title("Precision-recall trade-off")
            fig = px.scatter(d, x="recall", y="precision", color="model", text="model", size_max=14)
            fig.update_traces(marker=dict(size=14), textposition="top center", textfont_size=9)
            fig.update_layout(xaxis=dict(range=[-.05, 1.1]), yaxis=dict(range=[-.05, max(.5, float(d["precision"].max()) + .1)]))
            st.plotly_chart(style_fig(fig, 340, False), width="stretch")
            top_r = d[d["recall"] == d["recall"].max()]
            top_p = d[d["precision"] == d["precision"].max()]
            names = lambda x: " / ".join(x["model"].astype(str))  # noqa: E731  (ties are listed, never hidden)
            st.markdown(
                f"**Reading this chart.** Highest recall: **{names(top_r)}** (recall {top_r['recall'].iloc[0]}, "
                f"{int(top_r['false_positives'].max()):,} false positives at most). Highest precision: **{names(top_p)}** "
                f"(precision {top_p['precision'].iloc[0]}, recall {top_p['recall'].iloc[0]}). Casting a wider net catches every attack event "
                "but buries analysts in benign events; narrower detectors miss attacks. No approach here is good on both."
            )
            panel_title("Confusion matrix")
            cm_path = settings.results_dir / "MODEL_LAB_CONFUSION.json"
            if cm_path.exists():
                cms = json.loads(cm_path.read_text(encoding="utf-8"))
                mdl = st.selectbox("Model", MODEL_ORDER, index=5, key="lab_cm")
                cm = cms.get(f"{split}|{mdl}|{target}")
                if cm:
                    z = [[cm[0][0], cm[0][1]], [cm[1][0], cm[1][1]]]
                    fig = go.Figure(go.Heatmap(z=z, x=["Predicted normal", "Predicted attack"], y=["Actually normal", "Actually attack"], text=[[f"{v:,}" for v in r] for r in z], texttemplate="%{text}", colorscale=[[0, "#0b1628"], [1, "#0ea5e9"]], showscale=False))
                    fig.update_yaxes(autorange="reversed")
                    st.plotly_chart(style_fig(fig, 280, False), width="stretch")

    # ---------------------------------------------------------------- ablation
    with tabs[1]:
        ab = _csv("ABLATION_RESULTS.csv")
        if ab.empty:
            note("ABLATION_RESULTS.csv not found.", "warn")
        else:
            st.dataframe(ab, width="stretch", hide_index=True)
            metric_cols = [c for c in ab.columns if c != "ablation"]
            if (ab[metric_cols].nunique() <= 1).all():
                note("All ablation rows are IDENTICAL. Changing the graph / anomaly / temporal weights does not change which events are flagged; it only changes each campaign's risk score and ranking. The precision gain over the original configuration comes from structural filtering (excluding internal IPs and common domains), not from the weights.", "warn")
            long = ab.melt(id_vars="ablation", value_vars=["event_precision", "event_recall", "campaign_precision", "campaign_recall"])
            st.plotly_chart(style_fig(px.bar(long, x="ablation", y="value", color="variable", barmode="group"), 320), width="stretch")
            st.caption("Ablation was run on seed 42, which is also the test seed.")

    # ---------------------------------------------------------------- robustness
    with tabs[2]:
        rb = _csv("ROBUSTNESS_RESULTS.csv")
        if rb.empty:
            note("ROBUSTNESS_RESULTS.csv not found.", "warn")
        else:
            num = rb.drop(columns=["seed"]).select_dtypes("number")
            summ = num.agg(["mean", "std", "min", "max"]).T.round(4)
            c1, c2, c3 = st.columns(3)
            c1.metric("Event precision (mean ± std)", f"{summ.loc['event_precision', 'mean']} ± {summ.loc['event_precision', 'std']}")
            c2.metric("Event recall", f"{summ.loc['event_recall', 'mean']} ± {summ.loc['event_recall', 'std']}")
            c3.metric("Campaign precision", f"{summ.loc['campaign_precision', 'mean']} ± {summ.loc['campaign_precision', 'std']}")
            st.dataframe(rb, width="stretch", hide_index=True)
            long = rb.melt(id_vars="seed", value_vars=["event_precision", "event_recall", "campaign_precision", "campaign_recall"])
            long["seed"] = long["seed"].astype(str)
            st.plotly_chart(style_fig(px.bar(long, x="seed", y="value", color="variable", barmode="group"), 320), width="stretch")
            if st.button("Re-run ablation + 10-seed robustness (≈2 min)", key="run_rob"):
                from src.evaluation.phase3_experiments import run_phase3_experiments
                with st.spinner("Running 10 seeds..."):
                    run_phase3_experiments()
                    for n in ("ABLATION_RESULTS.csv", "ROBUSTNESS_RESULTS.csv"):
                        shutil.copy(settings.exports_dir / n, settings.results_dir / n)
                st.rerun()

    # ---------------------------------------------------------------- generalization
    with tabs[3]:
        gn = _csv("GENERALIZATION_RESULTS.csv")
        if st.button("Re-run generalization scenarios (≈10 s)", key="run_gen"):
            with st.spinner("Running unseen scenarios..."):
                run_generalization()
            st.rerun()
        if gn.empty:
            note("No generalization file yet.", "info")
        else:
            st.dataframe(gn, width="stretch", hide_index=True)
            miss = gn[gn["event_recall"] == 0]
            if not miss.empty:
                note(f"Failure case: in {', '.join(miss['scenario'])} the correlator found NONE of the attack events (recall 0). Reported as-is.", "crit")
            st.plotly_chart(style_fig(px.bar(gn.melt(id_vars="scenario", value_vars=["event_precision", "event_recall", "campaign_recall"]), x="scenario", y="value", color="variable", barmode="group"), 300), width="stretch")
            st.caption("Scenario parameters are re-implemented in code (seed 2026). Figures can differ from the table in FINAL_HACKATHON_REPORT.md, which had no script to reproduce it.")

    # ---------------------------------------------------------------- triage
    with tabs[4]:
        tr = _csv("EVIDENCE_TRIAGE_RESULTS.csv")
        sm = _csv("EVIDENCE_TRIAGE_SUMMARY.csv")
        st.markdown("Does the **label-free evidence layer** rank real campaigns above false-positive clusters better than the correlator's own risk score? (Truth = ≥50% of the cluster's events are malicious in the simulation.)")
        if st.button("Re-run evidence-triage experiment (≈1 min)", key="run_tri"):
            with st.spinner("Building evidence for every campaign on 10 seeds..."):
                run_evidence_triage()
            st.rerun()
        if tr.empty or sm.empty:
            note("No triage file yet.", "info")
        else:
            s = sm.iloc[0]
            m = st.columns(4)
            m[0].metric("Campaigns evaluated", int(s["campaigns"]))
            m[1].metric("Truly malicious", int(s["true_campaigns"]))
            m[2].metric("AUROC: correlator risk score", s.get("auroc_risk_score"))
            m[3].metric("AUROC: evidence triage score", s.get("auroc_triage_score"))
            note("AUROC below 0.5 means the risk score ranks false-positive clusters ABOVE real ones. The triage signals separate them perfectly here, but this reflects how the generator builds benign traffic (popular services used by everyone, attacker infrastructure used by few). The signals were designed after inspecting seed 42. Treat this as a demonstration of the method, not as proof of real-world performance.", "warn")
            fig = px.strip(tr.assign(truth=tr["is_true_campaign"].map({1: "real campaign", 0: "false-positive cluster"})), x="truth", y="triage_score", color="truth", hover_data=["seed", "campaign_id", "risk_score"], color_discrete_map={"real campaign": "#ef4444", "false-positive cluster": "#64748b"})
            st.plotly_chart(style_fig(fig, 300, False), width="stretch")

    # ---------------------------------------------------------------- log
    with tabs[5]:
        log = read_experiment_log()
        if not log:
            st.caption("No experiment run has been logged yet.")
        else:
            st.dataframe(pd.DataFrame([{"time (UTC)": e["timestamp_utc"], "experiment": e["experiment"], "seconds": e["runtime_seconds"], "git": e["git_commit"], "python": e["environment"]["python"], "scikit-learn": e["environment"]["scikit-learn"], "params": json.dumps(e["params"])[:140]} for e in log]), width="stretch", hide_index=True)
