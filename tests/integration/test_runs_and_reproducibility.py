"""Run history, failure safety, and exact reproducibility of the recorded experiments."""

import pandas as pd
import pytest

from database.db import get_session
from database.models import EventRecord, PipelineRunRecord
from database.repositories import load_pipeline_runs
from src.data_generator.generator import SyntheticDatasetGenerator
from src.pipeline import run_full_pipeline


def test_run_history_records_success_and_progress():
    stages = []
    df = SyntheticDatasetGenerator(seed=7).generate(num_events=500, num_campaigns=1)
    res = run_full_pipeline(df, dataset_name="hist_ok", progress_callback=lambda s, f: stages.append((s, f)), snapshot_before=True)
    assert res["run_id"].startswith("RUN-")
    fracs = [f for _, f in stages]
    assert fracs == sorted(fracs) and fracs[-1] == 1.0 and len(stages) >= 7
    with get_session() as s:
        runs = load_pipeline_runs(s)
    mine = next(r for r in runs if r["run_id"] == res["run_id"])
    assert mine["status"] == "success" and mine["stats"]["valid_events"] == 500 and mine["duration_s"] is not None


def test_failed_run_is_recorded_and_database_untouched():
    good = SyntheticDatasetGenerator(seed=3).generate(num_events=500, num_campaigns=1)
    run_full_pipeline(good, dataset_name="keep_me")
    with get_session() as s:
        before = s.query(EventRecord).count()
    bad = pd.DataFrame({"timestamp": ["not a date"] * 3, "event_type": ["???"] * 3})
    with pytest.raises(Exception):
        run_full_pipeline(bad, dataset_name="bad_run")
    with get_session() as s:
        after = s.query(EventRecord).count()
        failed = s.query(PipelineRunRecord).filter_by(status="failed").count()
    assert after == before > 0, "a failed run must not modify stored events"
    assert failed >= 1


@pytest.mark.slow
def test_model_lab_reproduces_recorded_experiments_exactly():
    """The six-model comparison must reproduce data/exports/experiment_results.csv for all 8 recorded rows."""
    from config.settings import BASE_DIR
    from src.evaluation.model_lab import run_model_comparison

    recorded = pd.read_csv(BASE_DIR / "data" / "exports" / "experiment_results.csv")
    got = run_model_comparison()["results_df"]
    names = {"1_Original_Graph": "Original Graph Correlation", "2_Weighted_Graph": "Improved Graph Correlation",
             "3_Graph_Plus_Anomaly": "Graph + Anomaly", "4_Graph_Anomaly_Temporal": "Graph + Anomaly + Temporal"}
    for _, r in recorded.iterrows():
        g = got[(got.split == r.split) & (got.model == names[r.experiment]) & (got.target == "coordinated_campaign")].iloc[0]
        assert (g.precision, g.recall, g.false_positives, g.true_positives) == (r.precision, r.recall, r.false_positives, r.true_positives), (r.split, r.experiment)
    assert set(got.model) == {"Rule-Based Detection", "Isolation Forest", *names.values()}
