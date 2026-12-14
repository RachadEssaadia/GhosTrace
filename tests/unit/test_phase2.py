"""Unit tests for Phase 2: Dataset Generator, Preprocessing, and SQLite."""

import tempfile
from pathlib import Path
import pandas as pd

from src.data_generator.generator import SyntheticDatasetGenerator
from src.preprocessing.preprocessor import preprocess_events
from database.db import init_db, get_session
from database.repositories import bulk_insert_events, load_events_df, save_dataset_record


def test_dataset_generator_reproducible():
    gen1 = SyntheticDatasetGenerator(seed=123)
    df1 = gen1.generate(num_events=500, num_campaigns=2)
    gen2 = SyntheticDatasetGenerator(seed=123)
    df2 = gen2.generate(num_events=500, num_campaigns=2)

    assert len(df1) == 500
    assert list(df1["timestamp"]) == list(df2["timestamp"])
    assert "coordinated_campaign" in df1["ground_truth_label"].values
    assert "isolated_anomaly" in df1["ground_truth_label"].values
    assert "normal" in df1["ground_truth_label"].values


def test_preprocessing_handles_invalid_and_duplicates():
    raw = pd.DataFrame(
        [
            {
                "event_id": "E1",
                "timestamp": "2026-03-01T10:00:00Z",
                "event_type": "auth",
                "source_ip": "10.0.0.1",
                "url": "https://evil.xyz/login",
            },
            {
                "event_id": "E1",
                "timestamp": "2026-03-01T10:00:00Z",
                "event_type": "auth",
                "source_ip": "10.0.0.1",
                "url": "https://evil.xyz/login",
            },
            {
                "event_id": "E2",
                "timestamp": "not-a-timestamp",
                "event_type": "dns",
                "source_ip": "bad-ip",
                "url": "malformed-url",
            },
        ]
    )
    valid_df, invalid_df, report = preprocess_events(raw)
    assert report.total_records == 3
    assert report.valid_records == 1
    assert report.invalid_records == 1
    assert report.duplicate_records == 1
    assert valid_df.iloc[0]["event_type"] == "authentication"
    assert valid_df.iloc[0]["domain"] == "evil.xyz"


def test_sqlite_persistence():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        db_path = str(Path(tmpdir) / "test.db")
        init_db(db_path)
        gen = SyntheticDatasetGenerator(seed=42)
        raw_df = gen.generate(num_events=100, num_campaigns=1)
        valid_df, _, _ = preprocess_events(raw_df)

        with get_session(db_path) as session:
            ds = save_dataset_record(
                session,
                {"name": "test_ds", "source_type": "generated", "total_records": len(valid_df)},
            )
            inserted = bulk_insert_events(session, valid_df, dataset_id=ds.id)
            assert inserted == 100

        with get_session(db_path) as session:
            loaded = load_events_df(session)
            assert len(loaded) == 100
