"""Upload safety, CSV injection, snapshots, status whitelist."""

import sqlite3

import pandas as pd
import pytest

from database.backup import backups_dir, list_snapshots, restore_snapshot, snapshot_database
from database.db import get_session, init_db
from database.repositories import update_campaign_status
from src.ingestion.loader import UnsafeUploadError, load_events_file_safe
from src.reporting.exporter import dataframe_to_csv_bytes, report_pdf_bytes, sanitize_csv_cell

CSV = b"timestamp,event_type,user_id\n2026-03-01 10:00:00,dns,u1\n"


def test_safe_loader_accepts_valid_csv_json_jsonl():
    assert len(load_events_file_safe(CSV, "a.csv")) == 1
    assert len(load_events_file_safe(b'[{"timestamp":"2026-03-01","event_type":"dns"}]', "a.json")) == 1
    assert len(load_events_file_safe(b'{"timestamp":"2026-03-01","event_type":"dns"}\n', "a.jsonl")) == 1


@pytest.mark.parametrize("name,data,msg", [
    ("evil.exe", CSV, "Unsupported"), ("evil.py", CSV, "Unsupported"), ("a.csv", b"", "empty"),
    ("a.csv", b"\xff\xfe\x00bad", "UTF-8"), ("a.csv", b"foo,bar\n1,2\n", "Missing required"),
    ("a.json", b"not json", "parse"), ("a.json", b'"str"', "list"),
])
def test_safe_loader_rejects(name, data, msg):
    with pytest.raises(UnsafeUploadError, match=msg):
        load_events_file_safe(data, name)


def test_safe_loader_limits_and_path_traversal():
    with pytest.raises(UnsafeUploadError, match="limit"):
        load_events_file_safe(CSV, "a.csv", max_bytes=10)
    big = b"timestamp,event_type\n" + b"2026-03-01,dns\n" * 20
    with pytest.raises(UnsafeUploadError, match="more than"):
        load_events_file_safe(big, "a.csv", max_rows=5)
    assert len(load_events_file_safe(CSV, "../../etc/passwd.csv")) == 1  # directory parts are stripped, never opened


def test_csv_formula_injection_neutralised():
    assert sanitize_csv_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert sanitize_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert sanitize_csv_cell("-5") == "-5" and sanitize_csv_cell("hello") == "hello"
    out = dataframe_to_csv_bytes(pd.DataFrame({"a": ["=1+1", "ok"]})).decode()
    assert "'=1+1" in out


def test_pdf_handles_unicode_and_long_tokens():
    pdf = report_pdf_bytes("T Σ", "## A\n- ≥ 5 → ok " + "x" * 300 + "\n| a | b |\n|---|---|\n| 1 | 2 |")
    assert pdf[:5] == b"%PDF-" and len(pdf) > 1000


def test_snapshot_restore_and_traversal_guard():
    init_db()
    from database.models import DatasetRecord, EventRecord
    from datetime import datetime
    with get_session() as s:
        s.query(EventRecord).delete()
        s.add(EventRecord(event_id="SNAP-1", timestamp=datetime(2026, 3, 1), event_type="dns"))
    snap = snapshot_database(label="unit")
    assert snap is not None and snap.exists()
    assert any(x["name"] == snap.name for x in list_snapshots())
    with get_session() as s:
        s.query(EventRecord).delete()
    restore_snapshot(snap.name)
    with sqlite3.connect(str(__import__("config.settings", fromlist=["x"]).settings.ghosttrace_db_path)) as con:
        assert con.execute("SELECT COUNT(*) FROM events WHERE event_id='SNAP-1'").fetchone()[0] == 1
    for bad in ("../test.db", "../../etc/passwd", "nope.db", "x.txt"):
        with pytest.raises(ValueError):
            restore_snapshot(bad)


def test_status_whitelist():
    init_db()
    with get_session() as s:
        with pytest.raises(ValueError):
            update_campaign_status(s, "CAMP-001", "Hacked")
