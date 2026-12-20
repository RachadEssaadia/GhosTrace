"""GhostTrace Live adapter: portable bundled engines, security guards, contracts, persistence."""

import json
from pathlib import Path

import pandas as pd
import pytest

from database.db import get_session
from database.models import AlertRecord, CampaignRecord, EntityRecord, EventRecord, PipelineRunRecord
from src.evaluation.evaluator import evaluate_detection_approaches
from src.evidence.explainer import build_campaign_evidence
from src.live.errors import LiveCaptureDenied, LiveDataError, LiveEngineUnavailable, LivePathError
from src.live.loader import live_root_source, load_module
from src.live.normalize import MAX_ACTION_LENGTH, alerts_from_live, events_from_windows, stable_alert_id, stable_event_id
from src.live.service import (
    MAX_SESSION_BYTES,
    analyze_offline,
    analyze_scenarios,
    default_scenario_paths,
    export_session_report_markdown,
    ingest_offline,
    load_latest_session,
    monitoring_status,
    request_interface_capture,
    resolve_capture,
    session_path,
)


def _write_synthetic_normal_csv(path: Path) -> Path:
    """Create a minimal RFC-5737 normal traffic CSV (no real IPs, MACs, or DNS)."""
    rows = [
        "frame.time_epoch,frame.len,ip.src,ipv6.src,ip.dst,ipv6.dst,tcp.dstport,udp.dstport,tcp.flags,dns.qry.name,frame.protocols"
    ]
    base_ts = 1_790_000_000.0
    for i in range(6):
        rows.append(f"{base_ts + i * 2:.3f},128,192.0.2.10,,198.51.100.20,,443,,0x0018,,eth:ethertype:ip:tcp")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return path


def test_bundled_engines_are_portable_without_env():
    root, kind = live_root_source()
    assert kind == "bundled"
    assert root.is_dir()
    status = monitoring_status()
    assert status["engine_available"] is True
    assert status["engine_source"] == "bundled"
    assert status["scenarios"]["PORT_SCAN"]["present"] is True
    assert status["scenarios"]["SYN_BURST"]["present"] is True
    # Relative capture path resolves cleanly inside the bundled root
    resolved = resolve_capture("dataset/attacks/port_scan/port_scan_enriched.csv")
    assert resolved.is_file()
    assert resolved.relative_to(root)


def test_default_scenario_paths_selects_present_only():
    paths = default_scenario_paths(None)
    assert "PORT_SCAN" in paths
    assert "SYN_BURST" in paths
    assert all(p.is_file() for p in paths.values())


def test_stable_ids_do_not_depend_on_row_order():
    assert stable_event_id("PORT_SCAN", "127.0.0.1", 100.9) == stable_event_id("PORT_SCAN", "127.0.0.1", 100.1)
    assert stable_event_id("PORT_SCAN", "127.0.0.1", 100) != stable_event_id("SYN_BURST", "127.0.0.1", 100)
    assert stable_alert_id("PORT_SCAN", "127.0.0.1", 100.9, "PORT_SCAN_CANDIDATE") == stable_alert_id(
        "PORT_SCAN", "127.0.0.1", 100.1, "PORT_SCAN_CANDIDATE"
    )
    assert stable_alert_id("PORT_SCAN", "127.0.0.1", 100, "PORT_SCAN_CANDIDATE") != stable_alert_id(
        "PORT_SCAN", "127.0.0.1", 100, "SYN_BURST_CANDIDATE"
    )


def test_malformed_windows_are_dropped_and_valid_ones_kept():
    features = pd.DataFrame(
        [
            {"scenario": "NORMAL", "src_ip": "192.0.2.2", "window_start": 1_700_000_000, "packet_count": 3,
             "tcp_syn_count": 0, "unique_syn_destination_ports": 0, "capture_file": "n.csv"},
            {"scenario": "NORMAL", "src_ip": "", "window_start": 1_700_000_010, "packet_count": 1, "capture_file": "n.csv"},
            {"scenario": "NORMAL", "src_ip": "192.0.2.2", "window_start": "bad", "packet_count": 1, "capture_file": "n.csv"},
        ]
    )
    events = events_from_windows(features, pd.DataFrame(), pd.DataFrame())
    assert len(events) == 1
    assert events.iloc[0]["event_type"] == "network_connection"
    assert events.iloc[0]["severity"] == "low"
    assert events.iloc[0]["source_system"] == "ghosttrace_live"
    assert events.iloc[0]["ground_truth_label"] == "normal"


def test_normal_rfc5737_capture_produces_no_attack_alerts(tmp_path, monkeypatch):
    from config.settings import settings

    normal_csv = _write_synthetic_normal_csv(tmp_path / "normal.csv")
    monkeypatch.setattr(settings, "live_captures_dir", str(tmp_path))
    analysis = analyze_scenarios({"NORMAL": normal_csv})
    assert not analysis.errors
    assert analysis.alerts.empty
    assert len(analysis.events) >= 1
    assert (analysis.events["ground_truth_label"] == "normal").all()
    assert (analysis.events["event_type"] == "network_connection").all()


def test_action_length_is_capped_for_db_schema_safety():
    features = pd.DataFrame(
        [{"scenario": "PORT_SCAN", "src_ip": "127.0.0.1", "window_start": 1_700_000_000, "packet_count": 200,
          "tcp_syn_count": 40, "unique_syn_destination_ports": 25, "capture_file": "ps.csv"}]
    )
    alerts = pd.DataFrame(
        [
            {"scenario": "PORT_SCAN", "src_ip": "127.0.0.1", "window_start": 1_700_000_000, "alert_type": "PORT_SCAN_CANDIDATE"},
            {"scenario": "PORT_SCAN", "src_ip": "127.0.0.1", "window_start": 1_700_000_000, "alert_type": "SYN_BURST_CANDIDATE"},
        ]
    )
    obs = pd.DataFrame(
        [
            {"scenario": "PORT_SCAN", "src_ip": "127.0.0.1", "window_start": 1_700_000_000, "observation": "HIGH_VOLUME_ACTIVITY"},
            {"scenario": "PORT_SCAN", "src_ip": "127.0.0.1", "window_start": 1_700_000_000, "observation": "UNUSUAL_DNS_ACTIVITY"},
        ]
    )
    events = events_from_windows(features, alerts, obs)
    assert len(events) == 1
    assert len(events.iloc[0]["action"]) <= MAX_ACTION_LENGTH
    assert events.iloc[0]["ground_truth_label"] is None  # no fabricated window-level GT


def test_alerts_from_live_enforces_event_fk_and_deduplicates():
    features = pd.DataFrame(
        [{"scenario": "PORT_SCAN", "src_ip": "127.0.0.1", "window_start": 1_700_000_000, "packet_count": 50,
          "tcp_syn_count": 20, "unique_syn_destination_ports": 15, "capture_file": "ps.csv"}]
    )
    alerts = pd.DataFrame(
        [
            {"scenario": "PORT_SCAN", "src_ip": "127.0.0.1", "window_start": 1_700_000_000, "alert_type": "PORT_SCAN_CANDIDATE",
             "evidence": "15 distinct ports", "tcp_syn_count": 20, "unique_syn_destination_ports": 15},
            {"scenario": "PORT_SCAN", "src_ip": "127.0.0.1", "window_start": 1_700_000_000, "alert_type": "PORT_SCAN_CANDIDATE",
             "evidence": "15 distinct ports", "tcp_syn_count": 20, "unique_syn_destination_ports": 15},
            {"scenario": "PORT_SCAN", "src_ip": "192.0.2.9", "window_start": 1_700_000_999, "alert_type": "SYN_BURST_CANDIDATE"},
        ]
    )
    evidence = pd.DataFrame(
        [{"evidence_id": "EV-0001", "scenario": "PORT_SCAN", "source_ip": "127.0.0.1", "window_start": 1_700_000_000,
          "evidence_status": "EXTRACTED", "observed_destination_ports": [80, 443], "observed_destinations": ["127.0.0.1"]}]
    )
    events = events_from_windows(features, alerts.iloc[:1], pd.DataFrame(), evidence)
    norm_alerts = alerts_from_live(alerts, events, evidence)
    assert len(norm_alerts) == 1
    item = norm_alerts[0]
    assert item["alert_id"].startswith("ALT-LIVE-")
    assert item["event_id"] == events.iloc[0]["event_id"]
    assert item["rule_id"] == "LIVE-PORT_SCAN_CANDIDATE"
    assert item["severity"] == "high"
    assert item["entity_id"] == "IP:127.0.0.1"
    assert "EV-0001" in item["description"]


def test_path_outside_live_root_is_rejected(tmp_path):
    outside = tmp_path / "outside.csv"
    outside.write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(LivePathError, match="outside"):
        resolve_capture(outside)


def test_explicit_missing_live_engine_root_fails_loudly(tmp_path, monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "ghosttrace_live_root", str(tmp_path))
    status = monitoring_status()
    assert status["engine_available"] is False
    assert status["engine_source"] == "unavailable"
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(LiveEngineUnavailable):
        analyze_scenarios({"BROKEN": bad})


def test_interface_capture_is_refused_and_does_not_open_a_socket():
    with pytest.raises(LiveCaptureDenied, match="disabled"):
        request_interface_capture("Ethernet")
    with pytest.raises(LiveCaptureDenied):
        request_interface_capture("")
    with pytest.raises(LiveCaptureDenied):
        request_interface_capture("../etc/passwd")


def test_malformed_capture_is_reported(tmp_path, monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "live_captures_dir", str(tmp_path))
    bad = tmp_path / "bad.csv"
    bad.write_text("not,a,packet\n1,2,3\n", encoding="utf-8")
    analysis = analyze_scenarios({"BROKEN": bad})
    assert analysis.events.empty
    assert analysis.errors
    assert "BROKEN" in analysis.errors[0]["scenario"]


def test_empty_capture_is_rejected(tmp_path, monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "live_captures_dir", str(tmp_path))
    empty = tmp_path / "empty.csv"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(LivePathError, match="empty"):
        resolve_capture(empty)


def test_bundled_laboratory_captures_detect_scan_and_burst():
    ev_mod = load_module("evidence")
    original_scenarios = dict(ev_mod.SCENARIOS)

    analysis = analyze_offline(["PORT_SCAN", "SYN_BURST"])
    assert dict(ev_mod.SCENARIOS) == original_scenarios

    assert not analysis.errors, analysis.errors
    assert analysis.summary["packets_valid"] > 0
    assert analysis.summary["duration_seconds"] >= 0
    kinds = set(analysis.alerts["alert_type"]) if not analysis.alerts.empty else set()
    assert "PORT_SCAN_CANDIDATE" in kinds
    assert "SYN_BURST_CANDIDATE" in kinds
    assert len(analysis.normalized_alerts) == len(analysis.alerts)
    assert analysis.events["ground_truth_label"].isna().all()
    assert (analysis.events["event_id"].str.startswith("LIVE-")).all()
    assert analysis.events["event_id"].is_unique
    assert (analysis.events["action"].str.len() <= MAX_ACTION_LENGTH).all()
    assert (analysis.correlations["relation"] == "CO_OCCURRING_BEHAVIORS").any()
    assert (analysis.correlations["relation"] == "TEMPORAL_SAME_SOURCE").any()
    assert "scenario" in analysis.correlations.columns
    extracted = analysis.evidence[analysis.evidence["evidence_status"] == "EXTRACTED"]
    assert len(extracted) > 0
    assert (extracted["matching_packets"] > 0).all()
    assert analysis.incidents
    scan = next(item for item in analysis.incidents if item["scenario"] == "PORT_SCAN")
    assert scan["evidence_ids"]
    assert scan["events"][0]["timestamp"]


def test_offline_ingest_persists_events_alerts_risk_and_session():
    result = ingest_offline(None, dataset_name="live_test")
    pipeline = result["pipeline"]
    sess = result["session"]
    assert pipeline["run_id"].startswith("RUN-")
    assert pipeline["preprocessing_report"].valid_records == len(result["analysis"].events)
    assert sess["session_id"].startswith("LSESS-")
    assert sess["pipeline_run_id"] == pipeline["run_id"]
    assert len(sess["event_links"]) == len(result["analysis"].events)
    assert sess["inputs"]
    assert len(sess["inputs"][0]["sha256"]) == 64

    md = export_session_report_markdown(sess)
    assert sess["session_id"] in md
    assert "PORT_SCAN" in md
    assert sess["inputs"][0]["sha256"] in md

    with get_session() as session:
        events = session.query(EventRecord).all()
        assert events
        assert all(row.source_system == "ghosttrace_live" for row in events)
        actions = " ".join(row.action or "" for row in events)
        assert "PORT_SCAN_CANDIDATE" in actions
        assert "SYN_BURST_CANDIDATE" in actions
        assert any("incident_id=" in (row.description or "") for row in events)
        assert any("evidence_ids=" in (row.description or "") for row in events)
        db_alerts = session.query(AlertRecord).all()
        assert len(db_alerts) == len(result["analysis"].normalized_alerts)
        assert all(a.alert_id.startswith("ALT-LIVE-") for a in db_alerts)
        loopback = session.query(EntityRecord).filter_by(entity_id="IP:127.0.0.1").first()
        assert loopback is not None and loopback.risk_score >= 75.0
        assert session.query(PipelineRunRecord).filter_by(status="success").count() >= 1
        assert session.query(CampaignRecord).count() == len(pipeline["campaigns"])
    if pipeline["campaigns"]:
        package = build_campaign_evidence(
            pipeline["campaigns"][0],
            pipeline["events_df"],
            pipeline["knowledge_graph"].graph,
            pipeline["alerts"],
            pipeline["temporal_info"],
        )
        assert package["campaign_id"] == pipeline["campaigns"][0]["campaign_id"]
        assert package["confirmed_facts"]
        assert "temporal" in package


def test_evaluator_does_not_fabricate_positives_for_unlabeled_windows():
    df = pd.DataFrame(
        [
            {"event_id": "LIVE-1", "is_anomaly": False, "ground_truth_label": "normal", "ground_truth_campaign": None},
            {"event_id": "LIVE-2", "is_anomaly": True, "ground_truth_label": None, "ground_truth_campaign": None},
        ]
    )
    res = evaluate_detection_approaches(df, [])
    assert res["evaluated"] is False


def test_load_latest_session_rejects_corrupt_and_oversized(monkeypatch):
    target = session_path()
    target.write_text("{not valid json", encoding="utf-8")
    assert load_latest_session() is None

    target.write_text(json.dumps({"version": "99.0"}), encoding="utf-8")
    assert load_latest_session() is None

    target.write_text("{}", encoding="utf-8")
    orig_stat = Path.stat

    class FakeStat:
        def __init__(self, real):
            self._real = real
            self.st_size = MAX_SESSION_BYTES + 1

        def __getattr__(self, name):
            return getattr(self._real, name)

    monkeypatch.setattr(Path, "stat", lambda self, *a, **kw: FakeStat(orig_stat(self, *a, **kw)) if self == target else orig_stat(self, *a, **kw))
    assert load_latest_session() is None


def test_ingest_does_not_wipe_database_or_session_when_analysis_fails(tmp_path, monkeypatch):
    from config.settings import settings
    from src.data_generator.generator import SyntheticDatasetGenerator
    from src.pipeline import run_full_pipeline

    df = SyntheticDatasetGenerator(seed=1).generate(num_events=200, num_campaigns=1)
    run_full_pipeline(df, dataset_name="keep_me")
    with get_session() as session:
        before = session.query(EventRecord).count()
    marker_session = session_path()
    marker_session.write_text(json.dumps({"version": "1.1", "dataset_name": "keep_session"}), encoding="utf-8")

    monkeypatch.setattr(settings, "live_captures_dir", str(tmp_path))
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b\n1,2\n", encoding="utf-8")
    monkeypatch.setitem(__import__("src.live.service", fromlist=["OFFLINE_SCENARIOS"]).OFFLINE_SCENARIOS, "PORT_SCAN", "bad.csv")
    with pytest.raises(LiveDataError, match="not modified"):
        ingest_offline(["PORT_SCAN"], dataset_name="should_not_land")
    with get_session() as session:
        assert session.query(EventRecord).count() == before
        assert session.query(EventRecord).first().source_system != "ghosttrace_live"
    assert load_latest_session()["dataset_name"] == "keep_session"
