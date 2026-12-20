"""Orchestrate GhostTrace Live without copying its engines or opening a network interface.

Data flow:
capture CSV -> Live detector -> Live correlation -> Live evidence ->
Live incident reconstruction -> Live investigation leads ->
GhostTrace event contract -> existing GhostTrace pipeline.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

import pandas as pd

from config.settings import settings
from src.live.errors import LiveCaptureDenied, LiveDataError, LiveEngineUnavailable, LiveIntegrationError, LivePathError
from src.live.loader import engine_available, live_root, live_root_source, load_module
from src.live.normalize import alerts_from_live, events_from_windows
from src.utils.logger import get_logger

logger = get_logger(__name__)

MAX_CAPTURE_BYTES = 50 * 1024 * 1024
MAX_SESSION_BYTES = 25 * 1024 * 1024
SESSION_VERSION = "1.1"
SUPPORTED_SESSION_VERSIONS = {"1.0", "1.1"}
_EVIDENCE_LOCK = threading.Lock()

OFFLINE_SCENARIOS = {
    "PORT_SCAN": "dataset/attacks/port_scan/port_scan_enriched.csv",
    "SYN_BURST": "dataset/attacks/syn_burst/syn_burst_enriched.csv",
    "NORMAL": "dataset/normal/normal_capture_enriched.csv",
}


@dataclass
class LiveAnalysis:
    """In-memory result of one Live pass. Raw packets are not retained."""

    features: pd.DataFrame
    alerts: pd.DataFrame
    observations: pd.DataFrame
    correlations: pd.DataFrame
    evidence: pd.DataFrame
    incidents: List[dict]
    gaps: List[dict]
    leads: List[dict]
    events: pd.DataFrame
    normalized_alerts: List[dict] = field(default_factory=list)
    scenario_stats: List[dict] = field(default_factory=list)
    errors: List[dict] = field(default_factory=list)
    duration_seconds: float = 0.0
    input_fingerprints: List[dict] = field(default_factory=list)
    engine_version: str = "unknown"

    @property
    def summary(self) -> Dict[str, Any]:
        return {
            "scenarios_ok": [s["scenario"] for s in self.scenario_stats if s.get("status") == "ok"],
            "scenarios_failed": [e["scenario"] for e in self.errors],
            "packets_seen": int(sum(s.get("original_packets", 0) for s in self.scenario_stats)),
            "packets_valid": int(sum(s.get("valid_packets", 0) for s in self.scenario_stats)),
            "feature_windows": int(len(self.features)),
            "alerts": int(len(self.alerts)),
            "normalized_alerts": int(len(self.normalized_alerts)),
            "observations": int(len(self.observations)),
            "correlations": int(len(self.correlations)),
            "evidence_records": int(len(self.evidence)),
            "incidents": int(len(self.incidents)),
            "investigation_gaps": int(len(self.gaps)),
            "investigation_leads": int(len(self.leads)),
            "ghosttrace_events": int(len(self.events)),
            "duration_seconds": self.duration_seconds,
        }


def capture_policy() -> Dict[str, Any]:
    """Describe interface capture. This function never opens a socket."""
    mode = str(settings.live_capture_mode or "disabled").strip().lower()
    allowed = [item.strip() for item in str(settings.live_allowed_interfaces or "").split(",") if item.strip()]
    authorized = mode == "authorized" and bool(allowed)
    return {
        "mode": "authorized" if authorized else "disabled",
        "configured_mode": mode,
        "allowed_interfaces": allowed if authorized else [],
        "interface_capture_implemented": False,
        "generates_traffic": False,
    }


def request_interface_capture(interface: str) -> None:
    """Refuse capture unless policy allows the interface, then still do not capture.

    No build of this adapter reads a NIC or transmits packets. Offline CSV analysis
    is the supported monitoring path.
    """
    name = str(interface or "").strip()
    if not name or len(name) > 64 or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 _-." for ch in name):
        raise LiveCaptureDenied("Interface name is missing or contains unsupported characters.")
    policy = capture_policy()
    if policy["mode"] != "authorized":
        raise LiveCaptureDenied(
            "Interface capture is disabled. Set LIVE_CAPTURE_MODE=authorized and LIVE_ALLOWED_INTERFACES "
            "to an explicit adapter name. No packets were read and no traffic was sent."
        )
    if name not in policy["allowed_interfaces"]:
        raise LiveCaptureDenied(f"Interface '{name}' is not in the authorized allow-list. No capture was started.")
    raise LiveCaptureDenied(
        "Interface capture is not implemented. No packets were read and no traffic was sent. "
        "Use an offline CSV capture instead."
    )


def captures_root() -> Path:
    """Return the validated base directory for offline CSV captures."""
    override = str(getattr(settings, "live_captures_dir", None) or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return live_root()


def resolve_capture(path: Path | str, root: Optional[Path] = None) -> Path:
    """Accept only a CSV inside the configured capture root (or Live root), up to 50 MB."""
    base = (root or captures_root()).resolve()
    if not base.is_dir():
        raise LiveEngineUnavailable(f"Capture root is not a directory: {base.name}")
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = base / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise LivePathError("Capture path is outside the configured GhostTrace Live root.") from exc
    if resolved.suffix.lower() != ".csv":
        raise LivePathError("Only CSV captures are accepted.")
    if not resolved.is_file():
        raise LivePathError(f"Capture file not found: {resolved.name}")
    size = resolved.stat().st_size
    if size <= 0:
        raise LivePathError(f"Capture file is empty: {resolved.name}")
    if size > MAX_CAPTURE_BYTES:
        raise LivePathError("Capture file exceeds the 50 MB offline limit.")
    return resolved


def _fingerprint(path: Path, scenario: str) -> dict:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"scenario": scenario, "file": path.name, "bytes": path.stat().st_size, "sha256": digest.hexdigest()}


def _empty(columns: List[str]) -> pd.DataFrame:
    return pd.DataFrame(columns=columns)


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, Path):
        return value.name
    if hasattr(value, "item"):
        try:
            return _jsonable(value.item())
        except Exception:
            pass
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return value
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    return str(value)


def _records(frame: pd.DataFrame) -> List[dict]:
    if frame is None or frame.empty:
        return []
    return _jsonable(frame.to_dict(orient="records"))


def _silence_call(func, *args, **kwargs):
    """Run a Live function. Live modules print progress; keep that out of the SOC log."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        return func(*args, **kwargs)


def analyze_scenarios(files: Mapping[str, Path], capture_root: Optional[Path] = None) -> LiveAnalysis:
    """Run the Live engines on already validated capture paths."""
    if not files:
        raise LiveDataError("No capture files were provided.")
    if not engine_available():
        raise LiveEngineUnavailable("GhostTrace Live modules are not available at GHOSTTRACE_LIVE_ROOT.")

    started = time.perf_counter()
    detector = load_module("detector")
    correlation = load_module("correlation")
    evidence_mod = load_module("evidence")
    reconstruction = load_module("reconstruction")
    intelligence = load_module("intelligence")
    engine_version = str(getattr(detector, "VERSION", "unknown"))

    feature_frames: List[pd.DataFrame] = []
    alert_frames: List[pd.DataFrame] = []
    observation_frames: List[pd.DataFrame] = []
    stats: List[dict] = []
    errors: List[dict] = []
    fingerprints: List[dict] = []
    resolved: Dict[str, Path] = {}

    for scenario, raw_path in files.items():
        label = str(scenario).strip() or "UNKNOWN"
        try:
            path = resolve_capture(raw_path, root=capture_root)
            frame, original, valid, ignored = _silence_call(detector.load_data, path)
            features = _silence_call(detector.extract_features, frame)
            if features.empty:
                raise LiveDataError("Feature extraction produced no windows.")
            features = features.copy()
            features["scenario"] = label
            features["capture_file"] = path.name
            alerts, observations = _silence_call(detector.analyze, features)
            if not alerts.empty:
                alerts = alerts.copy()
                alerts["scenario"] = label
                alerts["capture_file"] = path.name
                alert_frames.append(alerts)
            if not observations.empty:
                observations = observations.copy()
                observations["scenario"] = label
                observations["capture_file"] = path.name
                observation_frames.append(observations)
            feature_frames.append(features)
            resolved[label] = path
            fingerprints.append(_fingerprint(path, label))
            stats.append(
                {
                    "scenario": label,
                    "status": "ok",
                    "capture_file": path.name,
                    "original_packets": int(original),
                    "valid_packets": int(valid),
                    "ignored_packets": int(ignored),
                    "windows": int(len(features)),
                    "alerts": int(len(alerts)),
                    "observations": int(len(observations)),
                }
            )
            logger.info(
                "Live scenario %s: packets=%s valid=%s windows=%s alerts=%s",
                label, original, valid, len(features), len(alerts),
            )
        except (LiveIntegrationError, FileNotFoundError, ValueError, pd.errors.EmptyDataError, pd.errors.ParserError, OSError) as exc:
            errors.append({"scenario": label, "error": f"{type(exc).__name__}: {exc}"})
            logger.warning("Live scenario %s skipped: %s", label, exc)

    features = pd.concat(feature_frames, ignore_index=True) if feature_frames else _empty(["src_ip", "window_start"])
    alerts = pd.concat(alert_frames, ignore_index=True) if alert_frames else _empty(["src_ip", "window_start", "alert_type"])
    observations = pd.concat(observation_frames, ignore_index=True) if observation_frames else _empty(["src_ip", "window_start", "observation"])

    if not alerts.empty:
        alerts = alerts.reset_index(drop=True)
        alerts["alert_id"] = [f"A{i + 1:04d}" for i in range(len(alerts))]
        live_events = _silence_call(correlation.build_events, alerts)
        cooccurrences = _silence_call(correlation.detect_cooccurrences, live_events)
        temporal = _silence_call(correlation.detect_temporal_relations, live_events)
        correlations = pd.DataFrame(cooccurrences + temporal)
    else:
        live_events = _empty(["event_id"])
        correlations = _empty(["event_1", "event_2", "relation"])

    if not alerts.empty and resolved:
        # Guard module-global SCENARIOS so concurrent or subsequent calls cannot leak state.
        with _EVIDENCE_LOCK:
            previous_scenarios = getattr(evidence_mod, "SCENARIOS", {})
            evidence_mod.SCENARIOS = dict(resolved)
            try:
                evidence = _silence_call(evidence_mod.extract_evidence, alerts)
            finally:
                evidence_mod.SCENARIOS = previous_scenarios
    else:
        evidence = pd.DataFrame()

    if not live_events.empty:
        incidents = _silence_call(reconstruction.build_incidents, alerts, live_events, correlations, evidence)
    else:
        incidents = []

    gaps: List[dict] = []
    leads: List[dict] = []
    if evidence is not None and not evidence.empty:
        evidence = _silence_call(intelligence.assess_independence, evidence)
        gaps = _silence_call(intelligence.identify_investigation_gaps, evidence, incidents)
        leads = _silence_call(intelligence.generate_investigation_leads, evidence, incidents)

    events = events_from_windows(features, alerts, observations, evidence, incidents)
    normalized_alerts = alerts_from_live(alerts, events, evidence)
    return LiveAnalysis(
        features=features,
        alerts=alerts,
        observations=observations,
        correlations=correlations if correlations is not None else pd.DataFrame(),
        evidence=evidence if evidence is not None else pd.DataFrame(),
        incidents=incidents or [],
        gaps=gaps or [],
        leads=leads or [],
        events=events,
        normalized_alerts=normalized_alerts,
        scenario_stats=stats,
        errors=errors,
        duration_seconds=round(time.perf_counter() - started, 3),
        input_fingerprints=fingerprints,
        engine_version=engine_version,
    )


def default_scenario_paths(names: Optional[List[str]] = None) -> Dict[str, Path]:
    root = captures_root()
    if names is not None:
        unknown = [name for name in names if name not in OFFLINE_SCENARIOS]
        if unknown:
            raise LivePathError(f"Unknown offline scenario(s): {', '.join(unknown)}")
        return {name: root / OFFLINE_SCENARIOS[name] for name in names}
    present = {
        name: root / rel
        for name, rel in OFFLINE_SCENARIOS.items()
        if (root / rel).is_file()
    }
    if not present:
        raise LiveDataError(
            f"No offline capture CSV files found under '{root}'. "
            "Set LIVE_CAPTURES_DIR to a directory containing the expected CSV captures."
        )
    return present


def analyze_offline(names: Optional[List[str]] = None) -> LiveAnalysis:
    return analyze_scenarios(default_scenario_paths(names))


def session_path() -> Path:
    directory = settings.data_dir / "live_sessions"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "latest.json"


def _event_links(events: pd.DataFrame) -> List[dict]:
    if events is None or events.empty:
        return []
    cols = [
        "event_id",
        "timestamp",
        "event_type",
        "source_ip",
        "destination_ip",
        "hostname",
        "action",
        "severity",
        "status",
        "live_confidence",
        "live_incident_id",
        "live_evidence_ids",
    ]
    keep = [c for c in cols if c in events.columns]
    return _records(events[keep])


def session_document(
    analysis: LiveAnalysis,
    dataset_name: str,
    pipeline_run_id: Optional[str] = None,
    pipeline_stats: Optional[Dict[str, Any]] = None,
) -> dict:
    return {
        "version": SESSION_VERSION,
        "session_id": f"LSESS-{uuid.uuid4().hex[:10].upper()}",
        "created_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engine_version": analysis.engine_version,
        "dataset_name": dataset_name,
        "source_system": "ghosttrace_live",
        "pipeline_run_id": pipeline_run_id,
        "pipeline_stats": _jsonable(pipeline_stats or {}),
        "capture_policy": capture_policy(),
        "summary": analysis.summary,
        "scenario_stats": analysis.scenario_stats,
        "errors": analysis.errors,
        "inputs": analysis.input_fingerprints,
        "event_links": _event_links(analysis.events),
        "normalized_alerts": _jsonable(analysis.normalized_alerts),
        "alerts": _records(analysis.alerts),
        "observations": _records(analysis.observations),
        "correlations": _records(analysis.correlations),
        "evidence": _records(analysis.evidence),
        "incidents": _jsonable(analysis.incidents),
        "gaps": _jsonable(analysis.gaps),
        "leads": _jsonable(analysis.leads),
        "windows": _records(analysis.features),
    }


def write_session(document: dict) -> Path:
    target = session_path()
    temporary = target.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(document, indent=2), encoding="utf-8")
    temporary.replace(target)
    return target


def load_latest_session() -> Optional[dict]:
    path = session_path()
    if not path.is_file():
        return None
    try:
        if path.stat().st_size > MAX_SESSION_BYTES:
            logger.warning("Live session file exceeds max allowed size (%d bytes); ignoring.", MAX_SESSION_BYTES)
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Could not read Live session: %s", exc)
        return None
    if not isinstance(data, dict) or str(data.get("version")) not in SUPPORTED_SESSION_VERSIONS:
        return None
    return data


def export_session_report_markdown(session: Mapping[str, Any]) -> str:
    """Build a deterministic, evidence-grounded Markdown report for one Live monitoring session."""
    summary = session.get("summary") or {}
    lines = [
        f"# GhostTrace Live Monitoring Report — {session.get('session_id') or 'Session'}",
        "",
        f"> **Dataset:** `{session.get('dataset_name') or 'unknown'}`  ",
        f"> **Generated (UTC):** `{session.get('created_at_utc') or 'unknown'}`  ",
        f"> **Live Engine Version:** `{session.get('engine_version') or 'unknown'}`  ",
        f"> **Pipeline Run:** `{session.get('pipeline_run_id') or 'not persisted'}`  ",
        "> **Capture Policy:** Offline CSV analysis only — no network interface opened and no traffic generated.",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Scenarios processed | {', '.join(summary.get('scenarios_ok') or []) or 'none'} |",
        f"| Packets valid / seen | {summary.get('packets_valid', 0):,} / {summary.get('packets_seen', 0):,} |",
        f"| Feature windows (10 s) | {summary.get('feature_windows', 0):,} |",
        f"| Live detector alerts | {summary.get('alerts', 0):,} |",
        f"| Evidence records | {summary.get('evidence_records', 0):,} |",
        f"| Reconstructed incidents | {summary.get('incidents', 0):,} |",
        f"| GhostTrace events persisted | {summary.get('ghosttrace_events', 0):,} |",
        f"| Investigation leads / gaps | {summary.get('investigation_leads', 0)} / {summary.get('investigation_gaps', 0)} |",
        "",
    ]

    inputs = session.get("inputs") or []
    if inputs:
        lines.extend(["## Input Integrity (SHA-256)", ""])
        for inp in inputs:
            lines.append(
                f"- **{inp.get('scenario')}** (`{inp.get('file')}`, {inp.get('bytes', 0):,} bytes): `{inp.get('sha256')}`"
            )
        lines.append("")

    incidents = session.get("incidents") or []
    lines.extend(["## Reconstructed Incidents", ""])
    if not incidents:
        lines.append("- No incidents reconstructed for this session.")
    for inc in incidents:
        lines.extend([
            f"### {inc.get('incident_id')} — {inc.get('scenario')} (`{inc.get('source_ip')}`)",
            f"- **Window (UTC):** {inc.get('first_seen_utc')} to {inc.get('last_seen_utc')}",
            f"- **Behaviors:** {', '.join(inc.get('behavior_types') or []) or 'none'}",
            f"- **Evidence IDs:** {', '.join(inc.get('evidence_ids') or []) or 'none'}",
            f"- **Assessment:** {(inc.get('assessment') or {}).get('conclusion', 'Requires investigation.')}",
            "",
        ])

    leads = session.get("leads") or []
    if leads:
        lines.extend(["## Investigation Leads", ""])
        for lead in leads:
            lines.append(
                f"- **[{lead.get('priority')}] {lead.get('incident_id')} · {lead.get('lead')}:** "
                f"{lead.get('reason')} *Recommended action:* {lead.get('recommended_action')}"
            )
        lines.append("")

    gaps = session.get("gaps") or []
    if gaps:
        lines.extend(["## Investigation Gaps", ""])
        for gap in gaps:
            lines.append(
                f"- **[{gap.get('severity')}] {gap.get('evidence_id')} · {gap.get('gap')}:** {gap.get('recommendation')}"
            )
        lines.append("")

    lines.extend([
        "## Interpretation & Limitations",
        "",
        "- Alerts and correlations are investigation candidates, not proof of malicious intent or attribution.",
        "- Live correlation does not join separate experimental scenarios.",
        "- Evidence quality scores measure technical completeness only, not attack probability.",
        "- Triage confidence in GhostTrace events is a fixed heuristic for analyst prioritization.",
    ])
    return "\n".join(lines)


def ingest_offline(
    names: Optional[List[str]] = None,
    dataset_name: str = "ghosttrace_live_offline",
    progress_callback=None,
    snapshot_before: bool = False,
) -> Dict[str, Any]:
    """Analyse offline captures and persist them through the existing GhostTrace pipeline."""
    from src.pipeline import run_full_pipeline

    analysis = analyze_offline(names)
    if analysis.events.empty:
        detail = "; ".join(item["error"] for item in analysis.errors) or "no usable windows"
        raise LiveDataError(f"Live analysis produced no GhostTrace events ({detail}). The database was not modified.")

    pipeline = run_full_pipeline(
        analysis.events,
        dataset_name=dataset_name,
        source_type="live_offline",
        progress_callback=progress_callback,
        snapshot_before=snapshot_before,
        external_alerts=analysis.normalized_alerts,
    )
    # Write session artifact ONLY after the database transaction succeeds.
    pipeline_stats = {
        "events": len(analysis.events),
        "alerts_total": len(pipeline.get("alerts") or []),
        "live_alerts_merged": len(analysis.normalized_alerts),
        "entities": len(pipeline.get("entities") or []),
        "relationships": len(pipeline.get("relationships") or []),
        "campaigns": len(pipeline.get("campaigns") or []),
        "anomalies": int((pipeline.get("model_info") or {}).get("anomalies_detected", 0)),
    }
    document = session_document(
        analysis,
        dataset_name,
        pipeline_run_id=pipeline.get("run_id"),
        pipeline_stats=pipeline_stats,
    )
    write_session(document)
    logger.info(
        "Live offline ingest persisted %s events and %s alerts as %s (run=%s)",
        len(analysis.events),
        len(analysis.normalized_alerts),
        dataset_name,
        pipeline.get("run_id"),
    )
    return {"analysis": analysis, "session": document, "pipeline": pipeline}


def monitoring_status() -> Dict[str, Any]:
    """Lightweight status for the dashboard. Does not parse captures."""
    scenarios = {}
    root, source_kind = live_root_source()
    root_display = str(root)
    captures_display = str(getattr(settings, "live_captures_dir", None) or root_display)
    engine_ver = None
    available = False
    try:
        available = engine_available()
        if available:
            try:
                engine_ver = str(getattr(load_module("detector"), "VERSION", "unknown"))
            except LiveIntegrationError:
                engine_ver = None
        cap_root = captures_root()
        captures_display = str(cap_root)
        for name, relative in OFFLINE_SCENARIOS.items():
            path = cap_root / relative
            scenarios[name] = {
                "present": path.is_file(),
                "file": path.name,
                "bytes": path.stat().st_size if path.is_file() else 0,
            }
    except LiveEngineUnavailable as exc:
        return {
            "engine_available": False,
            "engine_source": "unavailable",
            "engine_version": None,
            "root": root_display,
            "captures_dir": captures_display,
            "detail": str(exc),
            "scenarios": {},
            "capture": capture_policy(),
            "session": load_latest_session(),
        }
    return {
        "engine_available": available,
        "engine_source": source_kind if available else "unavailable",
        "engine_version": engine_ver,
        "root": root_display,
        "captures_dir": captures_display,
        "detail": (
            f"Offline laboratory captures ready ({source_kind} Live engines)."
            if available
            else f"GhostTrace Live modules not found at '{root_display}'. Clear GHOSTTRACE_LIVE_ROOT to use bundled engines."
        ),
        "scenarios": scenarios,
        "capture": capture_policy(),
        "session": load_latest_session(),
    }
